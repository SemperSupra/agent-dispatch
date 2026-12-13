#!/usr/bin/env python3
"""B0-E2B1: public Meta Eureka five include-dependent overlay CPP+DTC gate.

Original GPL source is retained verbatim under upstream/meta-eureka-e2b1/.
This is source-derived isolated DTBO bytecode, not an applied production base,
actual board revision selection, kernel boot, native Quest MMIO or hardware.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess

COMMIT = "dbc2bc83a2b673f5d1c24ee9dadb0cd708ffda3f"
TREE = "e0a13073657bc747409f297dc46efe422e21e790"
SCOPE = "public-meta-eureka-five-include-dependent-overlay-compile-only"
ROOT = Path(__file__).parent / "upstream" / "meta-eureka-e2b1"
OVERLAYS = {
    "eureka-dev1-overlay.dts": "adb8d8b2198b748b25b910882c24c5324dcc93ce",
    "eureka-evt0-overlay.dts": "015479c1addc730f15fe5656c192d4cc06eb1aa5",
    "eureka-evt1-overlay.dts": "635ce630e6a9c1065eb9db06f1d435864b028c99",
    "eureka-evt1.5-overlay.dts": "df015440d88993abb137273d454e63f402ab9e41",
    "eureka-p1.2-overlay.dts": "001506964201f9bf32a8a015eda30e6fea4996a7",
}
COMMON = "eureka-nonpor-blu-uart-overrides.dtsi"
CLOCK = "qcom,camcc-anorak.h"
COMMON_SHA = "b27180ee4d0194857e56f5cbcf62c1422aaf226e"
CLOCK_SHA = "a7981ab3ec20415e5cb64860a21b6013dece1326"
SCHEMA = "quest3.eureka.include_overlay_compile/1"
SOURCE_PATTERN = re.compile(r'^// SPDX-License-Identifier: GPL-2.0')
MODEL = re.compile(r'\bmodel\s*=\s*"([^"]+)"\s*;')
BOARD = re.compile(r'\bqcom,board-id\s*=\s*<\s*(0x[0-9a-fA-F]+|\d+)\s+(0x[0-9a-fA-F]+|\d+)\s*>\s*;')
COMPAT = re.compile(r'\bcompatible\s*=\s*((?:"[^"]+"\s*,?\s*)+);')

def sha(data):
    return hashlib.sha256(data).hexdigest()

def git_blob(data):
    return hashlib.sha1(("blob %d\0" % len(data)).encode() + data).hexdigest()

def fail(text):
    raise ValueError(text)

def verify_source(name, data, expected):
    if not isinstance(data, bytes) or len(data) < 70 or git_blob(data) != expected:
        fail("official immutable Git blob mismatch: " + name)
    text = data.decode("utf-8")
    if name == CLOCK:
        if not text.startswith("/* SPDX-License-Identifier: GPL-2.0-only */") or (
                "#define CAM_CC_MCLK6_CLK" not in text):
            fail("clock header source/license or macro mismatch")
    else:
        if SOURCE_PATTERN.match(text) is None:
            fail("original GPL SPDX header missing: " + name)
    return text

def verify_overlay(name, data):
    if name not in OVERLAYS:
        fail("unapproved overlay " + name)
    text = verify_source(name, data, OVERLAYS[name])
    if text.count("/plugin/;") != 1 or text.count("/dts-v1/;") != 1:
        fail("not an original plugin overlay")
    expected = [COMMON] + (["dt-bindings/clock/" + CLOCK] if name.startswith("eureka-dev1") else [])
    include = re.findall(r'#\s*include\s*[<"]([^">]+)[">]', text)
    if sorted(include) != sorted(expected):
        fail("uncontrolled include closure for " + name + ": " + repr(include))
    models = MODEL.findall(text)
    boards = BOARD.findall(text)
    compats = COMPAT.findall(text)
    if len(models) != 1 or len(boards) != 1 or len(compats) != 1:
        fail("source metadata is missing or ambiguous: " + name)
    return {
        "original_source": name, "original_git_blob_sha1": git_blob(data),
        "original_sha256": sha(data), "model": models[0],
        "board_id": [int(v, 0) for v in boards[0]],
        "compatible": re.findall(r'"([^"]+)"', compats[0]),
        "source_direct_includes": include
    }

def command(args, stdout=None):
    p = subprocess.run(args, capture_output=True, timeout=30)
    if p.returncode:
        raise RuntimeError("native command failed: " + repr(args[:5]) +
                           " stderr=" + p.stderr[-2500:].decode("utf-8", "replace"))
    if stdout is not None:
        stdout.write_bytes(p.stdout)
    return p.stdout.decode("utf-8", "replace").strip()

def native(out):
    out.mkdir(parents=True, exist_ok=True)
    source = ROOT / "eureka"
    include = ROOT / "include"
    common = source / COMMON
    clock = include / "dt-bindings" / "clock" / CLOCK
    verify_source(COMMON, common.read_bytes(), COMMON_SHA)
    verify_source(CLOCK, clock.read_bytes(), CLOCK_SHA)
    original_dir = out / "original-source"
    original_dir.mkdir()
    (original_dir / COMMON).write_bytes(common.read_bytes())
    (original_dir / CLOCK).write_bytes(clock.read_bytes())
    records = []
    for name in sorted(OVERLAYS):
        original = (source / name).read_bytes()
        record = verify_overlay(name, original)
        (original_dir / name).write_bytes(original)
        prefix = out / name.removesuffix(".dts")
        processed = prefix.with_suffix(".preprocessed.dts")
        bytecode = prefix.with_suffix(".dtbo")
        command(["cpp", "-P", "-nostdinc", "-undef", "-D__DTS__",
                 "-I", str(include), "-I", str(source),
                 "-x", "assembler-with-cpp", str(source / name)], processed)
        processed_text = processed.read_text()
        if "#include" in processed_text or "CAM_CC_MCLK6_CLK" in processed_text:
            fail("transitive compiler substitution incomplete: " + name)
        command(["dtc", "-@", "-I", "dts", "-O", "dtb", "-o",
                 str(bytecode), str(processed)])
        raw = bytecode.read_bytes()
        if not 120 <= len(raw) <= 1024 * 1024 or raw[:4] != bytes.fromhex("d00dfeed"):
            fail("invalid DTBO magic/size: " + name)
        if struct.unpack_from(">I", raw, 4)[0] != len(raw):
            fail("DTBO FDT header total size mismatch: " + name)
        dumped = command(["dtc", "-I", "dtb", "-O", "dts", str(bytecode)])
        (out / (name + ".roundtrip.dts")).write_text(dumped + "\n")
        board = [int(x, 16) for x in command(
            ["fdtget", "-t", "x", str(bytecode), "/", "qcom,board-id"]).split()]
        model = command(["fdtget", "-t", "s", str(bytecode), "/", "model"])
        compat = command(["fdtget", "-t", "s", str(bytecode), "/", "compatible"]).split()
        if (model, board, compat) != (
                record["model"], record["board_id"], record["compatible"]):
            fail("compiled metadata changed: " + name)
        if "__fixups__" not in dumped or "qupv3_se12_2uart_rx_active" not in dumped or (
                "qupv3_se12_2uart_tx_active" not in dumped):
            fail("non-POR UART phandle fixups not present: " + name)
        record.update({
            "status": "EXECUTED_PASSED", "preprocessed_sha256": sha(processed.read_bytes()),
            "dtbo_sha256": sha(raw), "dtbo_size": len(raw), "fdt_magic": "d00dfeed",
            "expected_qualified_fixups": ["qupv3_se12_2uart_rx_active",
                                          "qupv3_se12_2uart_tx_active"],
            "compiled_model": model, "compiled_board_id": board,
            "compiled_compatible": compat
        })
        records.append(record)
        print("B0E2B1:COMPILED:" + name + ":" + record["dtbo_sha256"], flush=True)
    if len(records) != 5 or len({x["dtbo_sha256"] for x in records}) != 5:
        fail("missing/duplicate native compiled output")
    aliases = {}
    for item in records:
        aliases.setdefault(str(item["board_id"]), []).append(item["original_source"])
    receipt = {
        "schema": SCHEMA, "status": "EXECUTED_PASSED",
        "scope": SCOPE, "official_source_commit": COMMIT, "eureka_source_tree": TREE,
        "verified_source_count": len(records) + 2,
        "compiled_native_dtbo_count": len(records),
        "all_distinct": True, "board_id_groups": aliases,
        "original_nonpor_git_blob_sha1": COMMON_SHA,
        "original_clock_header_git_blob_sha1": CLOCK_SHA,
        "variants": records,
        "limitations": ["isolated include-dependent DTBO, not applied root DTB",
                        "does not compile eureka.dts or transitive Anorak closure",
                        "source board IDs not actual device selection",
                        "no production firmware or hardware MMIO IRQ DMA",
                        "synthetic native dtc not stock Horizon OS boot"]
    }
    (out / "receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    print("B0E2B1:NATIVE_5_DTBO_PASS")

def selftest():
    src = ROOT / "eureka" / "eureka-evt0-overlay.dts"
    original = src.read_bytes()
    assert verify_overlay(src.name, original)["board_id"] == [0x40, 0x2]
    cases = [original + b"x", original[:-1], b"bad",
             original.replace(b"/plugin/;", b"/plug-in/;"),
             original.replace(b"#include \"", b"#include \"../")]
    for data in cases:
        try:
            verify_overlay(src.name, data)
        except ValueError:
            pass
        else:
            raise AssertionError("altered original source admitted")
    try:
        verify_overlay("not-an-Eureka-overlay.dts", original)
    except ValueError:
        pass
    else:
        raise AssertionError("unapproved variant admitted")
    assert git_blob((ROOT / "eureka" / COMMON).read_bytes()) == COMMON_SHA
    assert git_blob((ROOT / "include" / "dt-bindings" / "clock" / CLOCK).read_bytes()) == CLOCK_SHA
    print("B0E2B1:SOURCE_ORACLE_PASS:1 positive/6 mutated refusals")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["selftest", "native"])
    parser.add_argument("--out", default="out/quest3-b0e2b1")
    a = parser.parse_args()
    if a.mode == "selftest":
        selftest()
    else:
        try:
            native(Path(a.out))
        except Exception as e:
            out = Path(a.out)
            out.mkdir(parents=True, exist_ok=True)
            (out / "first-failure.json").write_text(json.dumps({
                "stage": "NOT_ACCEPTED", "kind": type(e).__name__,
                "detail": str(e)[:2000]}, sort_keys=True, indent=2) + "\n")
            raise
