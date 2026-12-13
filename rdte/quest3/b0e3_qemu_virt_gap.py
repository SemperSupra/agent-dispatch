#!/usr/bin/env python3
"""B0-E3: bounded native QEMU ARM virt DTB vs public Meta Eureka source DTB.

Public source-only diagnostic. A device-tree compatible-string gap is not
proof that a QEMU device model is unavailable. Neither DTB nor -dtb creates
silicon, guest driver execution, production board identity, or Horizon boot.
"""
import argparse
import hashlib
import json
import pathlib
import re
import struct
import subprocess
import sys

ROOT_SHA = "3a2d0102f9ae1c0daf434a9d6e7940c90bb64fc2f71c277d87671d10d7a319e1"
META_COMMIT = "dbc2bc83a2b673f5d1c24ee9dadb0cd708ffda3f"
DEPENDENCY_KEYS = (
    "reg", "interrupts", "interrupts-extended", "clocks", "resets",
    "iommus", "power-domains", "interconnects", "interrupt-parent",
)
COMPAT_RE = re.compile(r'(?m)^\s*compatible\s*=\s*([^;]+);')
PROP_RE = re.compile(r'(?m)^\s*([a-zA-Z0-9_][a-zA-Z0-9_,+.#-]*)\s*=')

def require(condition, why):
    if not condition:
        raise ValueError(why)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def validate_fdt(raw):
    require(isinstance(raw, bytes) and 40 <= len(raw) < 16_000_000, "FDT size")
    header = struct.unpack_from(">10I", raw)
    magic, total, struct_off, strings_off, mem_off, version, last, _, slen, stlen = header
    require(magic == 0xd00dfeed and total == len(raw), "FDT magic/exact size mismatch")
    require(version >= 16 and last <= version and struct_off >= 40, "FDT header/version invalid")
    require(strings_off + slen <= total and struct_off + stlen <= total and mem_off < total,
            "FDT regions out of bounds")
    return {"size_bytes": total, "sha256": sha(raw), "version": version,
            "structure_bytes": stlen, "strings_bytes": slen}

def parse_dts(text):
    # dtc decompile uses a single quoted literal with an escaped NUL
    # separator for multi-string "compatible" values, not always commas.
    compatible = sorted(set(
        item for raw in COMPAT_RE.findall(text)
        for quoted in re.findall(r'"([^"]+)"', raw)
        for item in quoted.split(r"\0") if item
    ))
    properties = PROP_RE.findall(text)
    require(bool(compatible), "no compatible properties found in original native decompile")
    require(bool(properties), "no device properties found in native decompile")
    counts = {k: properties.count(k) for k in DEPENDENCY_KEYS}
    return {"compatible": compatible, "compatible_count": len(compatible),
            "property_count": len(properties), "dependency_property_occurrences": counts}

def diff(source, virt):
    a, b = set(source["compatible"]), set(virt["compatible"])
    require("qcom,anorak" in a and "oculus,eureka" in a,
            "official source-root identity absent")
    require(bool(b) and a != b, "native QEMU virt and source compatible sets not differentiated")
    return {
        "source_only_compatible_names": sorted(a - b),
        "virt_only_compatible_names": sorted(b - a),
        "shared_compatible_names": sorted(a & b),
        "source_only_count": len(a - b),
        "virt_only_count": len(b - a),
        "shared_count": len(a & b),
        "source_dependency_property_occurrences": source["dependency_property_occurrences"],
        "virt_dependency_property_occurrences": virt["dependency_property_occurrences"],
        "semantic_limit": "syntactic FDT name/property difference, not device-model equivalence or availability",
    }

def execute(argv, out, tag, timeout=70):
    p = subprocess.run(argv, capture_output=True, timeout=timeout)
    (out / (tag + ".stdout")).write_bytes(p.stdout)
    (out / (tag + ".stderr")).write_bytes(p.stderr)
    (out / (tag + ".exit")).write_text(str(p.returncode) + "\n")
    if p.returncode:
        raise RuntimeError("native " + tag + " returned " + str(p.returncode) + ": " +
                           p.stderr.decode("utf-8", "replace")[-1500:])
    return p.stdout

def selftest():
    original = {
        "compatible": ["qcom,anorak", "oculus,eureka", "qcom,foo"],
        "dependency_property_occurrences": {k: 2 for k in DEPENDENCY_KEYS},
    }
    synthetic_virt = {
        "compatible": ["linux,dummy-virt", "arm,pl011"],
        "dependency_property_occurrences": {k: 1 for k in DEPENDENCY_KEYS},
    }
    require(diff(original, synthetic_virt)["source_only_count"] == 3,
            "source-vs-virt positive comparator")
    # Real original DTC renders root as "qcom,anorak\0oculus,eureka":
    # prove parser does not lose either NUL-separated compatibility ID.
    raw_dtc = 'compatible = "qcom,anorak\\0oculus,eureka";\nreg = <0x40>;\n'
    decoded = parse_dts(raw_dtc)
    require(decoded["compatible"] == ["oculus,eureka", "qcom,anorak"],
            "escaped-NUL DTC compatible-list regression")
    bad = 0
    base = bytes.fromhex("d00dfeed") + struct.pack(">I", 40) + bytes(32)
    for fdt in (b"", b"bad", base, base + b"extra",
                bytes.fromhex("bad0feed") + base[4:]):
        try:
            validate_fdt(fdt)
        except ValueError:
            bad += 1
        else:
            raise AssertionError("altered/non-FDT native bytes admitted")
    invalid = [
        ({"compatible": ["qcom,foo"], "dependency_property_occurrences": {}}, synthetic_virt),
        (original, {"compatible": original["compatible"], "dependency_property_occurrences": {}}),
        (original, {"compatible": [], "dependency_property_occurrences": {}}),
    ]
    for src, dst in invalid:
        try:
            diff(src, dst)
        except ValueError:
            bad += 1
        else:
            raise AssertionError("invalid original/virt identity accepted")
    try:
        parse_dts('/ { model = "bad"; };\n')
    except ValueError:
        bad += 1
    else:
        raise AssertionError("missing compatible admitted")
    require(bad == 9, "negative refusal count")
    print(json.dumps({"result": "PASS", "synthetic_valid": 1,
                      "altered_or_missing_refusals": bad,
                      "scope": "offline metadata-only test, not native QEMU"}, sort_keys=True))

def native(root_dtb, out):
    require(not out.exists(), "refuse overwrite of evidence")
    out.mkdir(parents=True)
    state = {
        "schema": "quest3.eureka.b0e3.qemu-virt-dtb-differential/1",
        "status": "NOT_ACCEPTED",
        "official_meta_source_commit": META_COMMIT,
        "official_eureka_source_dtb_sha256": ROOT_SHA,
        "qemu_machine": "virt", "target_architecture": "aarch64",
        "mode": "native host generated DTB, no guest kernel/firmware/OS execution",
        "unqualified": ["source-name absence does not prove lack of device model",
                        "no production DTB or physical variant",
                        "no Quest SoC model, driver, MMIO/IRQ/DMA proof",
                        "no guest execution or native Eureka/Horizon boot",
                        "no CRE/Observatory joined actor session"],
    }
    def persist():
        (out / "manifest.json").write_text(json.dumps(state, sort_keys=True, indent=2) + "\n")
    persist()
    try:
        original = root_dtb.read_bytes()
        src_hdr = validate_fdt(original)
        require(sha(original) == ROOT_SHA, "original source root SHA256 changed")
        src_version = execute(["fdtget", "-t", "s", str(root_dtb), "/", "model"],
                              out, "meta-root-model").decode().strip()
        require(src_version == "Eureka", "expected Meta source-root model not observed")
        meta_compatible = execute(["fdtget", "-t", "s", str(root_dtb), "/", "compatible"],
                                  out, "meta-root-compatible").decode().strip().split()
        require(meta_compatible == ["qcom,anorak", "oculus,eureka"],
                "official immutable root compatible changed")
        board = execute(["fdtget", "-t", "x", str(root_dtb), "/", "qcom,board-id"],
                        out, "meta-root-board").decode().strip().split()
        require([int(v, 16) for v in board] == [64, 0],
                "official immutable root selector changed")
        version = execute(["qemu-system-aarch64", "--version"], out, "qemu-version").decode()
        machines = execute(["qemu-system-aarch64", "-machine", "help"],
                           out, "qemu-machine-help").decode()
        machine_lines = [l.strip() for l in machines.splitlines() if l.strip()]
        require(any(re.match(r"^virt(\s|$)", l) for l in machine_lines),
                "native virt machine absent from provider")
        named_eureka_machine = [l for l in machine_lines
                                if re.search(r"\b(eureka|anorak|quest3)\b", l, re.I)]
        guest_dtb = out / "qemu-virt-native.dtb"
        # QEMU machine-generated DTB is metadata, not a loaded device implementation.
        execute(["qemu-system-aarch64",
                 "-machine", "virt,gic-version=3,dumpdtb=" + str(guest_dtb),
                 "-cpu", "cortex-a72", "-smp", "4", "-m", "512M",
                 # Original R0 invoked implicit default NIC whose optional
                 # EFI ROM was missing. No NIC/ROM is in this bounded test.
                 "-nodefaults",
                 "-display", "none", "-serial", "none", "-monitor", "none"],
                out, "qemu-native-dumpdtb", timeout=50)
        virt_hdr = validate_fdt(guest_dtb.read_bytes())
        src_text = execute(["dtc", "-I", "dtb", "-O", "dts",
                            "-o", "-", str(root_dtb)], out, "source-dtc-decompile",
                           timeout=70).decode("utf-8", "replace")
        virt_text = execute(["dtc", "-I", "dtb", "-O", "dts",
                             "-o", "-", str(guest_dtb)], out, "virt-dtc-decompile",
                            timeout=70).decode("utf-8", "replace")
        source_desc, virt_desc = parse_dts(src_text), parse_dts(virt_text)
        compared = diff(source_desc, virt_desc)
        (out / "source-eureka-native.dts").write_text(src_text)
        (out / "qemu-virt-native.dts").write_text(virt_text)
        state.update(
            status="EXECUTED_PASSED_SOURCE_VIRT_DTB_DIFFERENTIAL",
            qemu_version=version.strip().splitlines()[0],
            source_dtb=src_hdr, virt_dtb=virt_hdr,
            source_root={"model": src_version, "compatible": meta_compatible,
                         "board_id": [64, 0]},
            native_named_eureka_machine_candidates=named_eureka_machine,
            qemu_virt_machine_supported=True,
            source_fdt_metadata=source_desc, virt_fdt_metadata=virt_desc,
            differential=compared,
        )
        persist()
        print(json.dumps({
            "status": state["status"], "qemu_version": state["qemu_version"],
            "root_source_sha256": src_hdr["sha256"],
            "virt_native_sha256": virt_hdr["sha256"],
            "source_compatible_count": source_desc["compatible_count"],
            "virt_compatible_count": virt_desc["compatible_count"],
            "shared_compatible_count": compared["shared_count"],
            "source_only_compatible_count": compared["source_only_count"],
            "native_named_eureka_machine_candidates": named_eureka_machine,
            "scope": "generated device-tree description only; no Quest hardware/boot",
        }, sort_keys=True), flush=True)
    except Exception as exc:
        state["first_failure"] = type(exc).__name__ + ": " + str(exc)
        persist()
        print(json.dumps({"status": state["status"], "first_failure": state["first_failure"]},
                         sort_keys=True), file=sys.stderr, flush=True)
        raise

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=["selftest", "native"])
    p.add_argument("--root-dtb", type=pathlib.Path)
    p.add_argument("--out", type=pathlib.Path, default=pathlib.Path("out/quest3-b0e3"))
    a = p.parse_args()
    if a.mode == "selftest":
        selftest()
    else:
        if a.root_dtb is None:
            p.error("--root-dtb is required")
        native(a.root_dtb.resolve(), a.out.resolve())
