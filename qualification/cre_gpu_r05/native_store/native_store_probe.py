#!/usr/bin/env python3
"""Real QEMU QTest qualification of a tightly bounded SM53 native LDG/IADD/STG slice.

Reads final guest RAM independently over QTest; the device-side store must be
performed by the exact modeled STG path, not by the prior PCAS result exporter.
This is NOT a Linux CUDA driver, arbitrary Maxwell program, or physical GPU.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import tempfile

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "cre_gpu_r01" / "qemu"))
from pcas_baseline import (
    DRAM, GPU, CODE, QMD, PTE, RESULT, CONTROL,
    RAMFC, USERD_GET, USERD_PUT, CONTROL_VALUE, SENTINEL, fixture,
    require, DONOR_REVISION,
)

NATIVE = {
    CODE + 0x10: 0xeed4200000070002,
    CODE + 0x18: 0xeed4200000470003,
    CODE + 0x28: 0x5c10000000370202,
    CODE + 0x30: 0xeedc200000870002,
}
# All source-defined real decoded effects and fetches must appear in this order.
SUCCESS = [
    "descriptor_fetch va=0x5000",
    "instruction_fetch va=0x6010",
    "instruction_fetch va=0x6018",
    "instruction_fetch va=0x6028",
    "instruction_fetch va=0x6030",
    "executed_ldg va=0x7000",
    "executed_ldg va=0x7004",
    "executed_iadd va=0x6028",
    "executed_stg va=0x7008",
]


def stage(method, left, right, mutation=None):
    words = fixture(method)
    # This is source-compiled UAM / envydis SM53 code, not a handwritten
    # replacement for Maxwell opcode bytes. Executed subset remains fixed.
    for pa, value in NATIVE.items():
        words[pa] = value & 0xFFFFFFFF
        words[pa + 4] = (value >> 32) & 0xFFFFFFFF
    words[RESULT - 4] = SENTINEL
    words[RESULT] = left
    words[RESULT + 4] = right
    words[RESULT + 8] = SENTINEL
    words[RESULT + 12] = SENTINEL
    if mutation:
        addr, value = mutation
        words[addr] = value
    return words


def execute(binary, output, label, method, left, right, *,
            mutation=None, native=True, expected=None, expected_markers=()):
    output.mkdir(parents=True, exist_ok=True)
    words = stage(method, left, right, mutation)
    events = []
    log = output / f"{label}-device.log"
    argv = [
        str(binary), "-machine", "tegrax1", "-m", "1024", "-audio", "driver=none",
        "-nodefaults", "-display", "none", "-serial", "none",
        "-monitor", "none", "-S", "-qtest", "stdio", "-d", "guest_errors", "-D", str(log),
    ]
    env = os.environ.copy()
    env["CRE_GPU_COMPUTE_FIXTURE"] = "1" if native else "0"
    env["CRE_GPU_NATIVE_STG"] = "1" if native else "0"
    with tempfile.TemporaryFile(mode="w+t") as errors:
        child = subprocess.Popen(
            argv, cwd=output, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=errors, text=True, bufsize=1
        )
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)

            def command(text):
                require(child.poll() is None, "QEMU terminated before command")
                child.stdin.write(text + "\n")
                child.stdin.flush()
                require(selector.select(timeout=8), f"native QTest timed out: {text}")
                reply = child.stdout.readline().strip()
                events.append({"command": text, "response": reply})
                return reply

            def write(addr, value):
                reply = command(f"writel 0x{addr:08x} 0x{value:08x}")
                require(reply == "OK", f"unexpected QTest write: {reply!r}")

            def read(addr):
                reply = command(f"readl 0x{addr:08x}")
                found = re.fullmatch(r"OK 0x([0-9a-fA-F]{1,16})", reply)
                require(found is not None, f"malformed QTest read: {reply!r}")
                value = int(found[1], 16)
                require(value <= 0xFFFFFFFF, "readl exceeded 32-bit width")
                return value

            try:
                require(read(GPU) == 0x12B000A1, "wrong T210 GPU identity")
                for addr, value in sorted(words.items()):
                    write(addr, value)
                    require(read(addr) == value, f"original RAM staging mismatch {addr:#x}")
                write(GPU + 0x800000, 0x80000000 | (RAMFC >> 12))
                write(USERD_PUT, 1)
                require(read(CONTROL) == 0, "disabled BAR1 unexpectedly emitted semaphore")
                require(read(RESULT + 8) == SENTINEL, "disabled BAR1 unexpectedly stored result")
                write(USERD_PUT, 0)
                write(GPU + 0x2254, 0x10000000)
                write(USERD_PUT, 1)
                after = {
                    "semaphore": read(CONTROL),
                    "before_guard": read(RESULT - 4),
                    "input_left": read(RESULT),
                    "input_right": read(RESULT + 4),
                    "result": read(RESULT + 8),
                    "after_guard": read(RESULT + 12),
                    "gpfifo_get": read(USERD_GET),
                }
                expected_result = expected if expected is not None else SENTINEL
                require(after == {
                    "semaphore": CONTROL_VALUE,
                    "before_guard": SENTINEL,
                    "input_left": left,
                    "input_right": right,
                    "result": expected_result,
                    "after_guard": SENTINEL,
                    "gpfifo_get": 1,
                }, f"model/guest readback mismatch for {label}: {after}")
            finally:
                if child.poll() is None:
                    child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
                child.stdin.close()
                child.stdout.close()
                errors.seek(0)
                raw_stderr = errors.read()
    require(child.returncode == 0, f"QEMU abnormal exit: {child.returncode}")
    lines = raw_stderr.splitlines()
    close = re.compile(r"\[I \+\d+\.\d+\] CLOSED")
    require(bool(lines) and bool(close.fullmatch(lines[-1])) and
            sum(close.fullmatch(s) is not None for s in lines) == 1,
            "QTest terminal closure missing/duplicated")
    require(len(lines) >= 3, "missing original QTest final pair")
    req, resp = events[-1]["command"], events[-1]["response"]
    require(re.fullmatch(r"\[R \+\d+\.\d+\] " + re.escape(req), lines[-3]) is not None and
            re.fullmatch(r"\[S \+\d+\.\d+\] " + re.escape(resp), lines[-2]) is not None,
            "raw QTest final request/reply not ordered")
    text = log.read_text() if log.exists() else ""
    markers = [
        line.removeprefix("CRE_R05_NATIVE event=") for line in text.splitlines()
        if line.startswith("CRE_R05_NATIVE event=")
    ]
    require(markers == list(expected_markers),
            f"unexpected source QEMU native instruction markers for {label}: {markers}")
    record = {
        "label": label, "machine": "tegrax1", "donor_revision": DONOR_REVISION,
        "workload": "EXACT_SM53_LDG_LDG_IADD_STG_FIXED_ONE_LANE",
        "scope": "SOURCE_QEMU_QTEST_MODEL_ONLY",
        "mode": "native_four_op" if native else "disabled",
        "qtest_events": events,
        "qemu_device_markers": markers,
        "qemu_exit": child.returncode,
        "qtest_closed": True,
        "guest_ram_independent_readback": after,
        "actual_guest_linux_driver": False,
        "physical_gpu": False,
        "fixture_owned_result_export": False if native else None,
    }
    (output / f"{label}-qtest.json").write_text(json.dumps(record, indent=2) + "\n")
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    binary = args.binary.resolve()
    require(binary.is_file(), "native QEMU binary missing")
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    require(digest == args.sha256, "model executable bytes not pinned")
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    arms = [
        ("valid", 0x0AF, 0xFFFFFFFF, 2, None, True, 1, SUCCESS),
        ("changed_operand", 0x0AF, 0xFFFFFFFF, 4, None, True, 3, SUCCESS),
        ("bad_qmd", 0x0AF, 0xFFFFFFFF, 2, (QMD + 72, 0x10016), True,
         None, ["descriptor_fetch va=0x5000", "refused_descriptor va=0x5000"]),
        ("bad_iadd", 0x0AF, 0xFFFFFFFF, 2, (CODE + 0x28, 0), True,
         None, ["descriptor_fetch va=0x5000",
                "instruction_fetch va=0x6010", "instruction_fetch va=0x6018",
                "refused_opcode va=0x6028"]),
        ("read_only_store", 0x0AF, 0xFFFFFFFF, 2,
         (PTE + 7 * 8, ((RESULT >> 12) << 4) | 5), True,
         None, SUCCESS[:-1] + ["refused_stg va=0x7008"]),
        ("plain_pcas", 0x0AE, 0xFFFFFFFF, 2, None, True, None, []),
        ("native_disabled", 0x0AF, 0xFFFFFFFF, 2, None, False, None, []),
    ]
    results = {}
    for label, method, left, right, mutation, native, expected, markers in arms:
        results[label] = execute(
            binary, out, label, method, left, right,
            mutation=mutation, native=native, expected=expected,
            expected_markers=markers
        )
    receipt = {
        "schema": "cre.gpu.r05.native-sm53-memory/1",
        "exact_source_binary_sha256": digest,
        "source_fixture_only": True, "actual_guest_driver": False,
        "native_sm53_program_subset_verified": True,
        "model_stg_wrote_guest_ram": True,
        "real_vendor_gpu_executed": False, "actual_cre_admission": False,
        "pass": True, "arms": {
            name: {
                "result": r["guest_ram_independent_readback"]["result"],
                "markers": r["qemu_device_markers"],
                "event_count": len(r["qtest_events"]),
                "exit": r["qemu_exit"],
                "qtest_closed": r["qtest_closed"]
            } for name, r in results.items()
        }
    }
    (out / "r05-native-sm53-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps({k: receipt[k] for k in (
        "schema", "native_sm53_program_subset_verified", "model_stg_wrote_guest_ram", "pass"
    )}, indent=2))


if __name__ == "__main__":
    main()
