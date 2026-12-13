#!/usr/bin/env python3
"""B0-E2A: compile source-exact public Eureka overlay candidates as isolated DTBOs.

This source-only/native-dtc experiment is NOT an applied overlay on a
production base DTB, an actual Quest board variant or emulated hardware proof.
GPL-2.0 original upstream donor source files remain verbatim in nearby upstream/.
"""
import argparse
import hashlib
import json
import pathlib
import re
import struct
import subprocess

COMMIT = "dbc2bc83a2b673f5d1c24ee9dadb0cd708ffda3f"
TREE = "e0a13073657bc747409f297dc46efe422e21e790"
SOURCES = {
    "eureka-dvt1.0-overlay.dts": "7b0134e391bd4b2f2a25e5be461ba7befbc0ec28",
    "eureka-dvt1.1-overlay.dts": "8218979f73e44bc8ed077e212a892734bcfadb80",
    "eureka-evt2.0-overlay.dts": "ee867db531409a8445dd973ef922cc1ccae2a7f2",
    "eureka-evt2.1-overlay.dts": "c3a8668f6811dc9b5ec111c3072f2f07d9a79cde",
    "eureka-evt2.2-overlay.dts": "3f2dcf47949b798e8f294d9c0c592d9a20654d9c",
    "eureka-pvt1.0-overlay.dts": "7a419a71c3aad9b3da945c736f9085b9f38a0cdf",
    "eureka-pvt1.1-overlay.dts": "facca7feb77c335b7d3ca0b86b6451ab42ef2b35",
    "eureka-sloane-overlay.dts": "5ff32528b4a933f95ee3b42e40d6ee75cf8b8f0f",
}
UPSTREAM = pathlib.Path(__file__).parent / "upstream" / "meta-eureka"
MODEL = re.compile(r'\bmodel\s*=\s*"([^"]+)"\s*;')
BOARD = re.compile(r'\bqcom,board-id\s*=\s*<\s*(0x[0-9a-fA-F]+|\d+)\s+(0x[0-9a-fA-F]+|\d+)\s*>\s*;')
COMPAT = re.compile(r'\bcompatible\s*=\s*((?:"[^"]+"\s*,?\s*)+);')
PREFIX = re.compile(r'\bcal-file-prefix\s*=\s*"([^"]+)"\s*;')


def git_blob(data):
    return hashlib.sha1(("blob %d\0" % len(data)).encode() + data).hexdigest()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def require_source(name, data):
    if name not in SOURCES:
        raise ValueError("unapproved overlay")
    if git_blob(data) != SOURCES[name]:
        raise ValueError("immutable official Git blob mismatch: " + name)
    text = data.decode("utf-8")
    if "#include" in text or "/include/" in text:
        raise ValueError("overlay has external include dependency")
    if not text.startswith("// SPDX-License-Identifier: GPL-2.0"):
        raise ValueError("source/license marker mismatch")
    if "/plugin/;" not in text or "/dts-v1/;" not in text:
        raise ValueError("not a DT overlay")
    models = MODEL.findall(text)
    boards = BOARD.findall(text)
    compatible = COMPAT.findall(text)
    if len(models) != 1 or len(boards) != 1 or len(compatible) != 1:
        raise ValueError("unexpected upstream overlay structure")
    return {
        "source": name, "model": models[0],
        "board_id": [int(v, 0) for v in boards[0]],
        "compatible": re.findall(r'"([^"]+)"', compatible[0]),
        "wifi_calibration_prefix_candidates": PREFIX.findall(text),
        "git_blob_sha1": git_blob(data), "sha256": sha256(data),
        "classification": "isolated-source overlay candidate; no production base applied",
    }


def run_cmd(args):
    p = subprocess.run(args, capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError("native command rejected: " + " ".join(args) + "\n" + p.stderr[-5000:])
    return p.stdout.strip()


def fdtget(dtbo, path, prop, kind):
    return run_cmd(["fdtget", "-t", kind, str(dtbo), path, prop]).split()


def native(out):
    out.mkdir(parents=True, exist_ok=True)
    records = []
    for name in sorted(SOURCES):
        source_file = UPSTREAM / name
        if not source_file.is_file():
            raise RuntimeError("immutable donor absent: " + name)
        data = source_file.read_bytes()
        record = require_source(name, data)
        stem = source_file.stem
        dtbo = out / (stem + ".dtbo")
        run_cmd(["dtc", "-@", "-I", "dts", "-O", "dtb", "-o", str(dtbo), str(source_file)])
        raw = dtbo.read_bytes()
        if len(raw) < 120 or len(raw) < struct.unpack_from(">I", raw, 4)[0] or raw[:4] != bytes.fromhex("d00dfeed"):
            raise RuntimeError("DTBO magic/size rejected: " + name)
        dumped = run_cmd(["dtc", "-I", "dtb", "-O", "dts", str(dtbo)])
        (out / (stem + ".decompiled.dts")).write_text(dumped + "\n")
        model = " ".join(fdtget(dtbo, "/", "model", "s"))
        compatible = fdtget(dtbo, "/", "compatible", "s")
        board_id = [int(x, 16) for x in fdtget(dtbo, "/", "qcom,board-id", "x")]
        if model != record["model"] or board_id != record["board_id"] or compatible != record["compatible"]:
            raise RuntimeError("compiled properties disagree with original source: " + name)
        # Native dtc -@ plugin bytecode must contain unresolved real base-label
        # fixups, otherwise an isolated dtbo cannot be honestly applied later.
        if "__fixups__" not in dumped or "wlan" not in dumped:
            raise RuntimeError("overlay missing upstream wlan phandle fixup: " + name)
        record["dtbo_sha256"] = sha256(raw)
        record["dtbo_bytes"] = len(raw)
        record["native_dtc_model"] = model
        record["native_dtc_board_id"] = board_id
        record["native_dtc_compatible"] = compatible
        record["plugin_base_fixups_present"] = True
        records.append(record)
        print("B0E2A:COMPILED:" + name + ":" + record["dtbo_sha256"], flush=True)
    # A duplicate board-ID is evidence of source ambiguity, not automatically
    # a defect; never infer production hardware revision from it.
    by_board = {}
    for rec in records:
        by_board.setdefault(tuple(rec["board_id"]), []).append(rec["source"])
    aliases = [{"board_id": list(pair), "overlay_candidates": members}
               for pair, members in by_board.items() if len(members) > 1]
    result = {
        "result": "EXECUTED_PASSED",
        "scope": "public source-exact isolated candidate DTBO compilation only",
        "source_commit": COMMIT, "eureka_tree": TREE,
        "compiled_overlay_count": len(records),
        "board_id_alias_candidates": aliases,
        "records": records,
        "unqualified": ["production base DTB", "overlay apply", "variant selection",
                        "MMIO", "IRQ", "clocks", "regulators", "hardware", "stock Horizon"],
    }
    if len(records) != 8:
        raise RuntimeError("incomplete compiled cohort")
    (out / "dtbo-manifest.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "records"}, sort_keys=True))


def selftest():
    src = UPSTREAM / "eureka-dvt1.0-overlay.dts"
    if not src.is_file():
        raise RuntimeError("fixture source missing")
    original = src.read_bytes()
    valid = require_source(src.name, original)
    assert valid["board_id"] == [0x10040, 0x3]
    assert "wlan" in original.decode()
    refusals = 0
    for wrong in (original + b"x", original[:-1], b"bad", original.replace(b"/plugin/;", b"/plug-in/;")):
        try:
            require_source(src.name, wrong)
        except ValueError:
            refusals += 1
    assert refusals == 4
    try:
        require_source("unknown-variant.dts", original)
    except ValueError:
        refusals += 1
    assert refusals == 5
    print(json.dumps({"result": "PASS", "valid": 1,
                      "source_mutations_refused": refusals,
                      "scope": "offline source admission only"}, sort_keys=True))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=("selftest", "native"))
    ap.add_argument("--out", default="out/quest3-eureka-b0e2a")
    args = ap.parse_args()
    if args.mode == "selftest":
        selftest()
    else:
        native(pathlib.Path(args.out).resolve())
