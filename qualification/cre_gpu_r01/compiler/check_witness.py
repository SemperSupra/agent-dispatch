#!/usr/bin/env python3
"""Build pinned compilers and exercise an independently decoded instruction."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile


UAM = "5a5afc2bae8b55409ab36ba45be63fcb73f68993"
UAM_SHA256 = "179a9485689d7fa4e1e0e6adc5bc2de279572588e88b5394370458c026348a50"
ENVYTOOLS = "f102b82381f3f11cee113d16374c87091db039d9"
ENVYTOOLS_SHA256 = "fed49495308b034c6a72893e3a472d6b98b7eb2ffd0b5738c26014d560b96ccc"
IADD = re.compile(r"([0-9a-f]+):\s+([0-9a-f]{8}) ([0-9a-f]{8})\s+iadd \$r(\d+) \$r(\d+) \$r(\d+)\s*")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def unpack(project, revision, digest, scratch):
    name = project.split("/")[1]
    archive = scratch / f"{name}.tar.gz"
    url = f"https://codeload.github.com/{project}/tar.gz/{revision}"
    subprocess.run(["curl", "-fsSL", "--max-time", "90", "-o", archive, url], check=True)
    if sha256(archive) != digest:
        raise ValueError(f"source digest mismatch for {project}")
    with tarfile.open(archive) as source:
        source.extractall(scratch, filter="data")
    return scratch / f"{name}-{revision}"


def run_logged(command, log, timeout, cwd=None):
    try:
        with log.open("wb") as output:
            subprocess.run(command, stdout=output, stderr=subprocess.STDOUT,
                           check=True, timeout=timeout, cwd=cwd)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        print(log.read_text(errors="replace")[-6000:], flush=True)
        raise


def extract_iadd(raw, disassembly):
    matches = [match for line in disassembly.splitlines() if (match := IADD.fullmatch(line))]
    if len(matches) != 1:
        raise ValueError(f"expected one plain register IADD, observed {len(matches)}")
    position, low, high, *operands = matches[0].groups()
    offset = int(position, 16)
    registers = [int(operand) for operand in operands]
    if offset % 32 == 0 or offset % 8 or offset + 8 > len(raw):
        raise ValueError(f"disassembler named an invalid instruction slot at offset {offset:#x}")
    if any(register >= 255 for register in registers):
        raise ValueError(f"disassembler named an unsupported register: {registers}")
    instruction = raw[offset:offset + 8]
    if int.from_bytes(instruction, "little") != int(high + low, 16):
        raise ValueError(f"disassembler bytes disagree with raw code at offset {offset:#x}")
    return offset, instruction, registers


def verify_witness(compiler, decoder, fixture, output, scratch):
    shader = output / "witness.comp"
    shutil.copyfile(fixture / shader.name, shader)
    for destination in (output, scratch):
        run_logged([compiler, "-s", "comp", "-r", destination / "witness.bin", "-t",
                    destination / "witness.tgsi", "-o", destination / "witness.dksh", shader],
                   destination / "compile.log", timeout=20)
        with (destination / "witness.disasm").open("wb") as log:
            subprocess.run([decoder, "-m", "gm107", "-i", "-n", destination / "witness.bin"],
                           stdout=log, check=True, timeout=20)

    names = ("witness.bin", "witness.tgsi", "witness.dksh", "witness.disasm")
    for name in names:
        if (output / name).read_bytes() != (scratch / name).read_bytes():
            raise ValueError(f"repeated compile produced different {name}")

    raw = (output / "witness.bin").read_bytes()
    offset, instruction, registers = extract_iadd(raw, (output / "witness.disasm").read_text())
    model = scratch / "model"
    model.mkdir()
    model_sources = sorted(path for path in (fixture.parent / "isa").glob("*.go")
                           if not path.name.endswith("_test.go"))
    for path in model_sources:
        shutil.copyfile(path, model / path.name)
    shutil.copyfile(fixture / "witness_test.go", model / "witness_test.go")
    (model / "go.mod").write_text("module compiler-witness\n\ngo 1.22\n")
    (model / "witness.iadd").write_bytes(instruction)
    (model / "witness.registers").write_bytes(bytes(registers))
    (model / "witness.bin").write_bytes(raw)
    run_logged(["go", "test", "-race", "-count=1", "-v", "./..."], output / "model-test.log",
               timeout=180, cwd=model)

    receipt = {
        "result": "pass",
        "scope": "compiler output, independent disassembly, and CPU instruction-slice emulation",
        "uam": {"revision": UAM, "archive_sha256": UAM_SHA256, "binary_sha256": sha256(compiler)},
        "envytools": {"revision": ENVYTOOLS, "archive_sha256": ENVYTOOLS_SHA256,
                      "binary_sha256": sha256(decoder)},
        "model_source_sha256": {path.name: sha256(path) for path in model_sources},
        "model_test_sha256": sha256(fixture / "witness_test.go"),
        "output_sha256": {name: sha256(output / name) for name in (shader.name, *names)},
        "raw_code_size": len(raw),
        "iadd_byte_offset": offset,
        "iadd_word_hex": f"{int.from_bytes(instruction, 'little'):016x}",
        "iadd_registers": registers,
        "repeated_outputs_byte_identical": True,
    }
    serialized = json.dumps(receipt, indent=2) + "\n"
    (output / "receipt.json").write_text(serialized)
    print(serialized, end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for logs and evidence")
    output = parser.parse_args().output.resolve()
    output.mkdir()
    fixture = Path(__file__).resolve().parent

    with tempfile.TemporaryDirectory(prefix="cre-uam-witness-") as directory:
        scratch = Path(directory)
        print(f"Building pinned UAM {UAM}", flush=True)
        uam_source = unpack("devkitPro/uam", UAM, UAM_SHA256, scratch)
        build = scratch / "build"
        run_logged(["meson", "setup", build, uam_source, "--buildtype=release"],
                   output / "uam-setup.log", timeout=240)
        jobs = str(min(os.cpu_count() or 1, 8))
        run_logged(["meson", "compile", "-C", build, "-j", jobs], output / "uam-build.log", timeout=900)

        print(f"Building pinned envytools {ENVYTOOLS}", flush=True)
        tree = unpack("envytools/envytools", ENVYTOOLS, ENVYTOOLS_SHA256, scratch)
        decoder = scratch / "envydis"
        sources = sorted(path for path in (tree / "envydis").glob("*.c") if path.name != "envyas.c")
        sources += sorted((tree / "util").glob("*.c"))
        sources += [tree / "easm" / name for name in ("easm.c", "easm_print.c", "easm_xfrm.c")]
        run_logged(["gcc", "-O2", "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
                    "-I", tree / "include", *sources, "-o", decoder],
                   output / "envydis-build.log", timeout=180)
        verify_witness(build / "uam", decoder, fixture, output, scratch)


if __name__ == "__main__":
    main()
