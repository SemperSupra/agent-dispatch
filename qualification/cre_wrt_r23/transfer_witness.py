#!/usr/bin/env python3
"""Bounded actual 88W8964 command-handler execution probe.

Replays only publicly pinned source bytes in ephemeral Unicorn guest memory.
This is PRECONDITION DISCOVERY, NOT source-built whole-handler equivalence.
Detailed search traces, input firmware and speculative program state stay transient.
"""
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time
import statistics
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, CS_MODE_LITTLE_ENDIAN
from urllib.request import Request, urlopen

from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN,
                     UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                     UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED,
                     UC_HOOK_MEM_FETCH_UNMAPPED, UC_MEM_READ, UC_MEM_WRITE,
                     UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED, UC_MEM_FETCH_UNMAPPED)
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR,
)

FW_SHA = "ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751"
FW_SIZE = 451040
FW_URL = ("https://raw.githubusercontent.com/kaloz/mwlwifi/"
          "db97edf20fadea2617805006f5230665fadc6a8c/bin/firmware/88W8964.bin")
OUT = Path("out")
OUT.mkdir(parents=True, exist_ok=True)
HANDLER = 0x37F58
PACKET = 0x90000000
STACK = 0x80000000
STOP = 0xF0000000
MMIOBASE = 0xA0004000
MMIO = 0xA000420C
REPORT = {
    "schema": "rdte.control-transfer-witness/1",
    "donor_workflow_blob": "9e975868d7a4931fabd454163062f2f0418d46aa",
    "donor_commit": "154593b28ab2c5077e2398aeea43fc6d7921da2e",
    "scope": "Native Unicorn isolated diagnostic comparison, no admitted firmware ABI or completion, no physical effect; raw firmware not retained.",
    "input_firmware_sha256": FW_SHA,
    "target_handler_address": hex(HANDLER),
    "source_grounded_abi_claim": "DRIVER_LAYOUT_ONLY",
    "source_built_handler_differential": False,
    "full_original_handler_execution_proven": False,
    "physical_device_executed": False,
    "rf_or_calibration_affected": False,
    "firmware_replaced": False,
    "native_driver_or_pcie_executed": False,
    "claim_ceiling": "BOUNDED_ORIGINAL_INSTRUCTION_PROBE_NOT_F3_ACCEPTANCE",
    "verdict": "NOT_RUN",
    "cases": [],
}


def acquire():
    with urlopen(Request(FW_URL, headers={"User-Agent": "wrt-f3-original-probe/1"}),
                 timeout=45) as response:
        data = response.read(FW_SIZE + 1)
    if len(data) != FW_SIZE or hashlib.sha256(data).hexdigest() != FW_SHA:
        raise ValueError("original firmware hash/size mismatch")
    pos, segments = 0, []
    while pos < len(data):
        if pos + 16 > len(data):
            raise ValueError("firmware truncated")
        kind, address, size, checksum = struct.unpack_from("<IIII", data, pos)
        if kind == 4:
            pos += 16
            break
        if kind != 1 or size < 4 or pos + 16 + size > len(data):
            raise ValueError("unsupported load record")
        segments.append((address, data[pos + 16:pos + 12 + size]))
        pos += size + 16
    if pos != len(data) or len(segments) != 855:
        raise ValueError("unexpected original firmware framing")
    return segments


def fault_record(uc, kind, addr, size):
    names = {UC_MEM_READ_UNMAPPED: "READ", UC_MEM_WRITE_UNMAPPED: "WRITE",
             UC_MEM_FETCH_UNMAPPED: "FETCH"}
    return {"kind": names.get(kind, "UNKNOWN"), "address": hex(addr),
            "access_size": size, "pc": hex(uc.reg_read(UC_ARM_REG_PC))}


def synthetic_controls():
    # Independently authored one-instruction ARM fixtures; not vendor code.
    results = []
    for expected, opcode in (("READ", 0xe5901000), ("WRITE", 0xe5801000), ("FETCH", 0xe12fff10)):
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
        uc.mem_map(0x10000, 0x1000)
        uc.mem_write(0x10000, struct.pack("<I", opcode))
        uc.reg_write(UC_ARM_REG_R0, 0x30000000)
        before = list(uc.mem_regions())
        seen = []
        def stop(uc, kind, addr, size, value, user):
            seen.append(fault_record(uc, kind, addr, size))
            return False
        uc.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED |
                    UC_HOOK_MEM_FETCH_UNMAPPED, stop)
        err = None
        try:
            uc.emu_start(0x10000, 0x10004, timeout=100000, count=8)
        except Exception as exc:
            err = type(exc).__name__
        passed = (len(seen) == 1 and seen[0]["kind"] == expected
                  and seen[0]["address"] == "0x30000000" and seen[0]["access_size"] == 4
                  and err == "UcError" and before == list(uc.mem_regions()))
        results.append({"expected": expected, "observed": seen, "error": err, "pass": passed})
    return results


def do_case(segments, setup, action, mode):
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    u.mem_map(0, 0x100000)   # Actual segments plus zeroed hypothetical .bss
    u.mem_map(0xD4800000, 0x20000)
    for addr, data in segments:
        u.mem_write(addr, data)
    u.mem_map(STACK, 0x10000)
    u.mem_map(PACKET, 0x1000)
    u.mem_map(MMIOBASE, 0x1000)
    u.mem_map(STOP, 0x1000)
    packet = struct.pack("<HHBBHHHBBBB", 0x001a, 16, 0x37, 2,
                         0x55aa, action, 0x83, 0x9b, 0, 0, 0)
    u.mem_write(PACKET, packet)
    u.mem_write(MMIO, struct.pack("<I", 0x1b))
    u.reg_write(UC_ARM_REG_SP, STACK + 0x8000)
    u.reg_write(UC_ARM_REG_LR, STOP)
    for reg, val in setup.items():
        u.reg_write(reg, val)
    sampled, mem_events, unmapped, n = [], [], [], [0]
    last_pc = [None]
    tail = []
    def isa(uc):
        return 'THUMB' if uc.reg_read(UC_ARM_REG_CPSR) & 0x20 else 'ARM'
    def describe(uc, addr, size):
        mode = isa(uc)
        cs = Cs(CS_ARCH_ARM, (CS_MODE_THUMB if mode == 'THUMB' else CS_MODE_ARM) | CS_MODE_LITTLE_ENDIAN)
        ins = list(cs.disasm(bytes(uc.mem_read(addr, size)), addr, count=1))
        return {'pc': hex(addr), 'isa': mode, 'width': size, 'mnemonic': ins[0].mnemonic if len(ins)==1 else 'UNKNOWN'}
    before_regions = list(u.mem_regions())
    def code(uc, addr, size, user):
        n[0] += 1
        last_pc[0] = addr
        tail.append(describe(uc, addr, size))
        if len(tail) > 3:
            tail.pop(0)
        if len(sampled) < 16:
            sampled.append(hex(addr))
    def access(uc, kind, addr, size, value, user):
        if MMIOBASE <= addr < MMIOBASE + 0x1000:
            mem_events.append({"type": "write" if kind == UC_MEM_WRITE else "read",
                               "address": hex(addr), "size": size})
            if addr != MMIO or size != 4:
                unmapped.append({"kind": "unqualified_hardware_register"})
                uc.emu_stop()
    def fail(uc, kind, addr, size, value, user):
        f = fault_record(uc, kind, addr, size)
        f['isa'] = isa(uc)
        unmapped.append(f)
        return False
    if mode == "detailed":
        u.hook_add(UC_HOOK_CODE, code)
    u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    u.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED |
               UC_HOOK_MEM_FETCH_UNMAPPED, fail)
    err = None
    wall0, cpu0 = time.perf_counter_ns(), time.thread_time_ns()
    try:
        u.emu_start(HANDLER, STOP, timeout=1400000, count=1500)
    except Exception as exc:
        err = type(exc).__name__
    wall_ns, cpu_ns = time.perf_counter_ns()-wall0, time.thread_time_ns()-cpu0
    answer = bytes(u.mem_read(PACKET, 16))
    return {
        "returned_to_caller": u.reg_read(UC_ARM_REG_PC) == STOP,
        "instruction_count": n[0] if mode == "detailed" else None,
        "first_pc": sampled[0] if sampled else None,
        "last_instruction_pc": hex(last_pc[0]) if last_pc[0] is not None else None,
        "first_16_pcs": sampled, "pre_fault_tail": tail, "mmio_events": mem_events,
        "memory_map_unchanged": before_regions == list(u.mem_regions()),
        "emu_wall_ns": wall_ns, "calling_thread_cpu_ns": cpu_ns,
        "unmodeled": unmapped[:3], "execution_error_class": err,
        "cmd_response_word_changed": answer[0:2] != packet[0:2],
        "status_field_changed": answer[6:8] != packet[6:8],
        "value_field_changed": answer[12] != packet[12],
        "mmio_changed": u.mem_read(MMIO, 4) != struct.pack("<I", 0x1b),
    }


def main():
    import unicorn
    if unicorn.__version__ != "2.1.4":
        raise ValueError("Unicorn version drift")
    segments = acquire()
    REPORT["loader_segments_verified"] = len(segments)
    setups = [
        ("r0_packet", {UC_ARM_REG_R0: PACKET}),
        ("r1_packet", {UC_ARM_REG_R1: PACKET}),
        ("r0_r1_packet", {UC_ARM_REG_R0: PACKET, UC_ARM_REG_R1: PACKET}),
        ("r2_packet", {UC_ARM_REG_R2: PACKET}),
        ("r0_packet_r1_action", {UC_ARM_REG_R0: PACKET, UC_ARM_REG_R1: 1}),
        ("r0_packet_r2_packet", {UC_ARM_REG_R0: PACKET, UC_ARM_REG_R2: PACKET}),
    ]
    REPORT["synthetic_controls"] = synthetic_controls()
    if not all(c["pass"] for c in REPORT["synthetic_controls"]):
        raise ValueError("synthetic classification failed")
    for action in (0, 1):
        for i, (label, setup) in enumerate(setups):
            order = ("detailed", "fault_only") if (action+i)%2 == 0 else ("fault_only", "detailed")
            for mode in order:
                result = do_case(segments, setup, action, mode)
                REPORT["cases"].append({"variant": label, "action": action,
                    "mode": mode, "runtime_state": "ZEROED_HYPOTHETICAL_BSS_UNQUALIFIED",
                    "observation": result})
    assert len(REPORT["cases"]) == 24
    pairs = []
    for action in (0, 1):
        for label, _ in setups:
            rows = {r["mode"]: r["observation"] for r in REPORT["cases"]
                    if r["action"] == action and r["variant"] == label}
            a, b = rows["detailed"], rows["fault_only"]
            for x in (a, b):
                assert x["execution_error_class"] == "UcError" and x["memory_map_unchanged"]
                assert not any(x[k] for k in ("returned_to_caller", "cmd_response_word_changed",
                    "status_field_changed", "value_field_changed", "mmio_changed"))
                assert x["mmio_events"] == [] and len(x["unmodeled"]) == 1
                f = x["unmodeled"][0]
                assert f["kind"] in ("READ", "WRITE", "FETCH") and f["address"] == "0xffff508c"
                assert f["access_size"] in (1, 2, 4, 8)
            assert a["unmodeled"] == b["unmodeled"]
            assert a["first_pc"] == hex(HANDLER) and a["instruction_count"] == 32
            assert b["first_pc"] is None and b["instruction_count"] is None
            assert a["unmodeled"][0]["kind"] == "FETCH"
            assert len(a["pre_fault_tail"]) == 3 and not b["pre_fault_tail"]
            assert a["pre_fault_tail"][-1]["pc"] == a["last_instruction_pc"]
            assert all(t["mnemonic"] != "UNKNOWN" for t in a["pre_fault_tail"])
            assert a["unmodeled"][0]["isa"] in ("ARM", "THUMB")
            if a["unmodeled"][0]["kind"] in ("READ", "WRITE"):
                assert a["last_instruction_pc"] == a["unmodeled"][0]["pc"]
            pairs.append({"variant": label, "action": action, "fault": a["unmodeled"][0],
                          "last_instruction": a["pre_fault_tail"][-1],
                          "mode_changed": a["pre_fault_tail"][-1]["isa"] != a["unmodeled"][0]["isa"]})
    REPORT["pairs"] = pairs
    REPORT["summary"] = {}
    for mode in ("detailed", "fault_only"):
        cohort = [r["observation"] for r in REPORT["cases"] if r["mode"] == mode]
        REPORT["summary"][mode] = {
            "cases": len(cohort),
            "per_instruction_callbacks": sum(r["instruction_count"] or 0 for r in cohort),
            "median_emu_wall_ns": statistics.median(r["emu_wall_ns"] for r in cohort),
            "median_calling_thread_cpu_ns": statistics.median(r["calling_thread_cpu_ns"] for r in cohort)}
    REPORT["verdict"] = "PASS_TRANSFER_WITNESS_NO_ABI_ADMISSION"
    REPORT["claim_ceiling"] = "PRE_TRANSFER_INSTRUCTION_AND_FAULT_ISA_ONLY; NO MAPPING OR HANDLER COMPLETION"



try:
    main()
except Exception as exc:
    REPORT["verdict"] = "BLOCKED_OR_FALSIFIED"
    REPORT["error"] = {"type": type(exc).__name__, "message": str(exc)[:400]}

(OUT / "transfer-witness.json").write_text(
    json.dumps(REPORT, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps({
    "verdict": REPORT["verdict"], "count": len(REPORT["cases"]),
    "full_handler_proven": REPORT["full_original_handler_execution_proven"],
    "unique_first_pcs": sorted(set(
        x["observation"]["first_pc"] for x in REPORT["cases"]
        if x["observation"]["first_pc"] is not None)),
    "error": REPORT.get("error"),
}))
sys.exit(0 if REPORT["verdict"] ==
         "PASS_TRANSFER_WITNESS_NO_ABI_ADMISSION" else 1)
