#!/usr/bin/env python3
"""VP-TCG1: compose unchanged VP-GDB1 with QEMU TCG executed-PC callback.

Only exact source-pinned, public synthetic fixture, no real Horizon/Quest target.
Plugin is observation-only. The runner itself is a deterministic R0 workcell.
"""
import argparse
import hashlib
import importlib.util
import json
import pathlib
import re
import subprocess

VP_GDB_BLOB = "c19865859f9749122071b3ae6021ac2a8148fb6e"
QEMU_HEADER_BLOB = "4daab6efd291214fab935ee3d44fad95f28152ee"
PLUGIN_SCHEMA = "cre.tcg.exec-vs-translation/1"


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def git_blob(data):
    return hashlib.sha1(("blob %d\0" % len(data)).encode() + data).hexdigest()


def read_original_module():
    path = pathlib.Path(__file__).with_name("vpgdb1_qemu_cross_vantage.py")
    need(path.is_file() and git_blob(path.read_bytes()) == VP_GDB_BLOB,
         "previous qualified VP-GDB1 source did not match expected bytes")
    spec = importlib.util.spec_from_file_location("vp_gdb1", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def parse_log(text):
    found = re.findall(r"(?m)^VP_TCG1_FINAL:(\{[^\n]*\})$", text)
    need(len(found) == 1, "QEMU plugin final execution report absent/duplicate")
    obj = json.loads(found[0])
    need(type(obj) is dict and obj.get("schema") == PLUGIN_SCHEMA, "QEMU plugin schema")
    required = ("translated_tbs", "translated_insns", "executed_tbs",
                "executed_pc_0x40000000", "executed_pc_0x40000004",
                "cpu0_executed_tbs", "cpu1_executed_tbs")
    for key in required:
        need(type(obj.get(key)) is int and 0 < obj[key] < 2**63,
             "QEMU plugin counter missing/zero/invalid: " + key)
    need(obj.get("scope") == "synthetic ARM64 QEMU TCG, callback not silicon",
         "QEMU plugin false authority scope")
    # Unique translated blocks may execute repeatedly. Do NOT impose translated
    # >= executed: the metrics count different things, neither is a clock.
    return obj


def offline_test():
    m = read_original_module()
    m.selftest()
    good = {
        "schema": PLUGIN_SCHEMA, "translated_tbs": 500, "translated_insns": 1500,
        "executed_tbs": 1000, "executed_pc_0x40000000": 1,
        "executed_pc_0x40000004": 1, "cpu0_executed_tbs": 800,
        "cpu1_executed_tbs": 200,
        "scope": "synthetic ARM64 QEMU TCG, callback not silicon"}
    text = "VM noise\nVP_TCG1_FINAL:" + json.dumps(good,sort_keys=True) + "\n"
    assert parse_log(text) == good
    refused = 0
    variants = [text + "VP_TCG1_FINAL:" + json.dumps(good) + "\n",
                text.replace("VP_TCG1_FINAL:", "NOT_PLUGIN:"),
                text.replace(PLUGIN_SCHEMA, "wrong")]
    for field in ("translated_tbs", "translated_insns", "executed_tbs",
                  "executed_pc_0x40000000", "executed_pc_0x40000004",
                  "cpu0_executed_tbs", "cpu1_executed_tbs"):
        bad = dict(good);bad[field] = 0
        variants.append("VP_TCG1_FINAL:"+json.dumps(bad)+"\n")
    for bad_text in variants:
        try:
            parse_log(bad_text)
        except (RuntimeError, ValueError):
            refused += 1
        else:
            raise RuntimeError("accepted malicious execution evidence")
    need(refused == 10, "TCG receipt mutation count")
    print(json.dumps({"result": "PASS", "valid": 1, "mutations_refused": refused,
                      "prior_vp_gdb_blob": VP_GDB_BLOB}, sort_keys=True))


def native(root):
    root.mkdir(parents=True, exist_ok=True)
    module = read_original_module()
    header = pathlib.Path(__file__).parent / "vendor/qemu-8.2.2/qemu-plugin.h"
    need(header.is_file() and git_blob(header.read_bytes()) == QEMU_HEADER_BLOB,
         "QEMU 8.2.2 official GPL plugin header identity mismatch")
    src = pathlib.Path(__file__).with_name("vptcg1_native_plugin.c")
    plugin = root / "libcre_tcg_exec.so"
    subprocess.run(["cc", "-O2", "-fPIC", "-shared", "-fvisibility=hidden",
                    "-Wall", "-Wextra", "-Werror", "-std=gnu11",
                    "-I", str(src.parent), "-o", str(plugin), str(src)], check=True)
    original_popen = subprocess.Popen
    def bounded_popen(argv, *args, **kwargs):
        need(type(argv) is list and argv,
             "non-list or empty subprocess command refused")
        if argv[0] != "qemu-system-aarch64":
            # Preserve the accepted parent's native cross-compiler invocation;
            # only the one source-owned QEMU command receives a plugin.
            return original_popen(argv, *args, **kwargs)
        need("-plugin" not in argv and "-nodefaults" in argv and
             "-nic" in argv and "-S" in argv,
             "unadmitted QEMU plugin target")
        return original_popen(argv + ["-plugin", str(plugin)], *args, **kwargs)
    # The original source is unchanged; this wrapper only adds one read-only
    # QEMU plugin to its single owned synthetic VM launch.
    module.subprocess.Popen = bounded_popen
    try:
        module.native(root)
    finally:
        module.subprocess.Popen = original_popen
    parent_receipt = json.loads((root / "receipt.json").read_text())
    need(parent_receipt.get("status") == "EXECUTED_PASSED" and
         parent_receipt.get("state", {}).get("gdb_pc_before") == "0x40000000" and
         parent_receipt.get("state", {}).get("gdb_pc_after") == "0x40000004",
         "original native GDB/QMP/UART sensor regressed")
    plugin_log = (root / "qemu.stderr").read_text(errors="replace")
    measurements = parse_log(plugin_log)
    result = {"scope": "public synthetic QEMU guest, TCG callbacks and GDB/QMP/UART",
              "status": "EXECUTED_PASSED",
              "parent_vp_gdb_receipt_sha256": hashlib.sha256(
                  (root / "receipt.json").read_bytes()).hexdigest(),
              "plugin_sha256": hashlib.sha256(plugin.read_bytes()).hexdigest(),
              "plugin_header_blob": QEMU_HEADER_BLOB,
              "parent_qualified_source_blob": VP_GDB_BLOB,
              "execution": measurements,
              "limitations": [
                  "TCG callback counts observations, not physical hardware",
                  "translated blocks and executed blocks have different cardinalities",
                  "read-only plugin does not establish process isolation or CRE admission",
                  "Ghidra native static functions are a separate x86_64 ELF, not same executable"
              ]}
    (root / "tcg-receipt.json").write_text(json.dumps(result,sort_keys=True,indent=2))
    print(json.dumps(result,sort_keys=True))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=("selftest", "native"))
    ap.add_argument("--out", default="out/quest3-vptcg1")
    args = ap.parse_args()
    if args.mode == "selftest":
        offline_test()
    else:
        native(pathlib.Path(args.out).resolve())
