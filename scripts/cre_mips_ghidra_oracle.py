#!/usr/bin/env python3
"""Actual Ghidra headless -> static ELF symbol -> QEMU/GDB triangulation.

Adopts the exact public Ghidra exporter from a pinned, independently qualified
predecessor. Only the source-generated MIPS fixture is admitted; no vendor bytes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

import importlib.util

_SUBSTRATE = Path(__file__).with_name("cre_mips_gdb_vantage.py")
_SPEC = importlib.util.spec_from_file_location("cre_mips_gdb_vantage", _SUBSTRATE)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("pinned substrate absent")
qemu_witness = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(qemu_witness)

SCHEMA = "cre.public.mips-ghidra-qemu-triangulation/1"
EXPORTER_GIT_BLOB = "c1a21f15f265ad07dd054652a54c4b18f2374e71"
MAX_EXPORT_BYTES = 2 * 1024 * 1024


class Refusal(ValueError):
    """Fail closed and keep source, filesystem and debugger contents private."""


def need(ok: bool, code: str) -> None:
    if not ok:
        raise Refusal(code)


def parse_export(document: dict, function_entry: int, function_size: int) -> dict:
    need(type(document) is dict and set(document) == {
        "schema", "image_base", "executable_format", "functions"}, "EXPORT_ENVELOPE")
    need(document["schema"] == "ghidra-function-ranges/v1", "EXPORT_SCHEMA")
    base = document["image_base"]
    need(type(base) is str and base.isascii() and base.isdecimal(), "IMAGE_BASE")
    base = int(base)
    need(type(document["executable_format"]) is str and
         "ELF" in document["executable_format"], "NOT_ELF")
    functions = document["functions"]
    need(type(functions) is list and 0 < len(functions) <= 1024, "FUNCTION_BUDGET")
    matches = []
    for row in functions:
        need(type(row) is dict and set(row) == {"name", "entry", "ranges"}, "FUNCTION_SHAPE")
        need(type(row["entry"]) is str and row["entry"].isascii() and
             row["entry"].isdecimal(), "FUNCTION_ENTRY")
        if int(row["entry"]) == function_entry:
            matches.append(row)
    need(len(matches) == 1, "FUNCTION_ENTRY_UNIQUE")
    row = matches[0]
    need(type(row["name"]) is str and 0 < len(row["name"]) < 256, "FUNCTION_NAME")
    ranges = row["ranges"]
    need(type(ranges) is list and 1 <= len(ranges) <= 32, "BODY_RANGES")
    endpoints = []
    for item in ranges:
        need(type(item) is dict and set(item) == {"start", "end_exclusive"}, "INTERVAL_SHAPE")
        need(all(type(item[x]) is str and item[x].isascii() and item[x].isdecimal()
                 for x in ("start", "end_exclusive")), "INTERVAL_NUMBER")
        start, end = int(item["start"]), int(item["end_exclusive"])
        need(base <= start < end <= 2**64 - 1, "INTERVAL_LIMIT")
        need(function_entry <= start and end <= function_entry + function_size,
             "INTERVAL_BEYOND_SYMBOL")
        endpoints.append((start, end))
    endpoints.sort()
    for a, b in zip(endpoints, endpoints[1:]):
        need(a[1] <= b[0], "INTERVAL_OVERLAP")
    need(sum(start <= function_entry < end for start, end in endpoints) == 1,
         "ENTRY_OUTSIDE_BODY")
    return {"ghidraFunctionEntryMatchesNm": True,
            "functionEntryInsideBody": True,
            "bodyWithinIndependentSymbolSize": True,
            "functionIntervalCount": len(endpoints),
            "imageBaseBound": True}


def symbol_size(text: str, target: str) -> int:
    result = []
    for row in text.splitlines():
        bits = row.split()
        if len(bits) == 4 and bits[3] == target and bits[2] in ("t", "T"):
            try:
                result.append((int(bits[0], 16), int(bits[1], 16)))
            except ValueError as exc:
                raise Refusal("SYMBOL_HEX") from exc
    need(len(result) == 1 and 0 < result[0][1] <= 256, "SYMBOL_SIZE")
    return result[0][1]


def execute(ghidra_home: Path, exporter: Path) -> dict:
    java = ghidra_home.resolve() / "support" / "analyzeHeadless"
    need(java.is_file() and os.access(java, os.X_OK), "GHIDRA_NOT_INSTALLED")
    need(exporter.name == "ReversingExportFunctions.java" and exporter.is_file(),
         "EXPORTER_NOT_AVAILABLE")
    blob = subprocess.run(["git", "hash-object", str(exporter)],
                          capture_output=True, text=True, timeout=5, check=True)
    need(blob.stdout.strip() == EXPORTER_GIT_BLOB, "EXPORTER_BLOB_DRIFT")
    with tempfile.TemporaryDirectory(prefix="cre-ghidra-mips-") as directory:
        root = Path(directory)
        os.chmod(root, 0o700)
        source, obj, binary = root / "witness.S", root / "witness.o", root / "witness"
        source.write_text(qemu_witness.SOURCE, encoding="ascii")
        qemu_witness.invoke(["mips-linux-gnu-as", "-32", "-march=mips32r2",
                             "-o", str(obj), str(source)])
        qemu_witness.invoke(["mips-linux-gnu-ld", "-m", "elf32btsmip", "-e",
                             "_start", "-o", str(binary), str(obj)])
        raw = binary.read_bytes()
        need(len(raw) < 65536 and raw[:6] == b"\x7fELF\x01\x02" and
             int.from_bytes(raw[18:20], "big") == 8, "SYNTH_ELF_ID")
        static = qemu_witness.symbols_from_nm(
            qemu_witness.invoke(["mips-linux-gnu-nm", "-n", str(binary)]).stdout)
        sz = symbol_size(qemu_witness.invoke(
            ["mips-linux-gnu-nm", "-S", "--defined-only", str(binary)]).stdout,
            "guarded")
        project = root / "projects"
        project.mkdir(mode=0o700)
        ghidra_out = root / "functions.json"
        process = subprocess.run(
            [str(java), str(project), "cre-generated-mips",
             "-import", str(binary), "-scriptPath", str(exporter.parent),
             "-postScript", exporter.name, str(ghidra_out),
             "-max-cpu", "2", "-analysisTimeoutPerFile", "120",
             "-deleteProject"],
            text=True, capture_output=True, stdin=subprocess.DEVNULL,
            timeout=240, check=False,
        )
        need(process.returncode == 0 and ghidra_out.is_file() and
             0 < ghidra_out.stat().st_size <= MAX_EXPORT_BYTES, "HEADLESS_NOT_QUALIFIED")
        need("REVERSING_GHIDRA_EXPORT_FUNCTION_COUNT=" in process.stdout,
             "GHIDRA_EXPORT_MARKER")
        ghidra = parse_export(json.loads(ghidra_out.read_text(encoding="utf-8")),
                              static["guarded"], sz)
        need(binary.read_bytes() == raw, "STATIC_TO_RUNTIME_IMAGE_CHANGED")
        runtime = qemu_witness.execute_case(root, binary, static, False)
        need(binary.read_bytes() == raw, "RUNTIME_IMAGE_CHANGED")
        need(runtime["exitCode"] == 7 and runtime["guardedEntryMatchesStatic"],
             "MIPS_GDB_RUNTIME")
        return {
            "schema": SCHEMA, "claimCeiling": "NATIVE_PUBLIC_SYNTHETIC_GHIDRA_MIPS_QEMU_ONLY",
            "sourceKind": "INDEPENDENTLY_AUTHORED_ASSEMBLY",
            "sourceSha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "binarySha256": hashlib.sha256(raw).hexdigest(),
            "exporterGitBlob": EXPORTER_GIT_BLOB,
            "arch": "ELF32_BIG_ENDIAN_MIPS32R2", "cpu": "24KEc",
            "staticOracle": "mips-linux-gnu-nm",
            "dynamicObserver": "qemu-mips-static+gdb-multiarch",
            "staticAnalysis": "official-ghidra-analyzeHeadless",
            "ghidra": ghidra, "qemu": runtime,
            "sameBinaryAcrossTools": True, "sourceAndRuntimeAddressSpaceCorrelated": True,
            "debuggerSocketPrivate": True, "originalBinaryPublished": False,
            "programBytesPublished": False, "debuggerTracePublished": False,
            "ghidraProjectPublished": False, "ghidraTraceRmiConnected": False,
            "originalFritzBinaryExecuted": False, "physicalMeshObserved": False,
            "mutationAuthority": "NONE",
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ghidra-home", type=Path, required=True)
    parser.add_argument("--exporter", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    try:
        result = execute(args.ghidra_home, args.exporter)
        message, code = "CRE_GHIDRA_QEMU_MIPS_TRIANGULATION_PASS", 0
    except Exception as exc:
        result = {"schema": SCHEMA, "claimCeiling": "NONE",
                  "oracleSatisfied": False, "failureClass": type(exc).__name__,
                  "ghidraTraceRmiConnected": False, "originalFritzBinaryExecuted": False,
                  "mutationAuthority": "NONE"}
        message, code = "CRE_GHIDRA_QEMU_NOT_QUALIFIED", 2
    with args.receipt.open("x", encoding="ascii") as output:
        json.dump(result, output, indent=2, sort_keys=True)
        output.write("\n")
    print(message)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
