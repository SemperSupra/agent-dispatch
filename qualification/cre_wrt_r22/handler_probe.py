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
from urllib.request import Request, urlopen

from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN,
                     UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
                     UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED,
                     UC_HOOK_MEM_FETCH_UNMAPPED, UC_MEM_READ, UC_MEM_WRITE)
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

FW_SHA = "ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751"
FW_SIZE = 451040
FW_URL = ("https://raw.githubusercontent.com/kaloz/mwlwifi/"
          "db97edf20fadea2617805006f5230665fadc6a8c/bin/firmware/88W8964.bin")
OUT = Path(os.environ.get("WRT_R22_OUT", "/tmp/wrt-r22"))
OUT.mkdir(parents=True, exist_ok=True)
HANDLER = 0x37F58
PACKET = 0x90000000
STACK = 0x80000000
STOP = 0xF0000000
MMIOBASE = 0xA0004000
MMIO = 0xA000420C
REPORT = {
    "schema": "wrt-f3-original-handler-precondition-probe/1",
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


def do_case(segments, setup, action):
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
    def code(uc, addr, size, user):
        n[0] += 1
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
        unmapped.append({"kind": "unmapped_read_write_or_fetch", "address": hex(addr)})
        return False
    u.hook_add(UC_HOOK_CODE, code)
    u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
    u.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED |
               UC_HOOK_MEM_FETCH_UNMAPPED, fail)
    err = None
    try:
        u.emu_start(HANDLER, STOP, timeout=1400000, count=1500)
    except Exception as exc:
        err = type(exc).__name__
    answer = bytes(u.mem_read(PACKET, 16))
    return {
        "returned_to_caller": u.reg_read(UC_ARM_REG_PC) == STOP,
        "instruction_count": n[0], "first_pc": sampled[0] if sampled else None,
        "first_16_pcs": sampled, "mmio_events": mem_events,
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
    for action in (0, 1):
        for label, setup in setups:
            result = do_case(segments, setup, action)
            REPORT["cases"].append({
                "variant": label, "action": action,
                "runtime_state": "ZEROED_HYPOTHETICAL_BSS_UNQUALIFIED",
                "observation": result})
    if len(REPORT["cases"]) != 12 or any(
        x["observation"]["first_pc"] != hex(HANDLER) for x in REPORT["cases"]
    ):
        raise ValueError("not all exact original instruction trials executed")
    # No direct handler response/full-stack claim from calling an internal
    # function without its real scheduler and surrounding runtime state.
    REPORT["verdict"] = "PASS_BOUNDED_HANDLER_INSTRUCTION_EXECUTION_WITH_UNRESOLVED_ABI"
    REPORT["claim_ceiling"] = "ORIGINAL_HANDLER_ENTRY_EXECUTED_PRECONDITIONS_NOT_RECONSTRUCTED"


try:
    main()
except Exception as exc:
    REPORT["verdict"] = "BLOCKED_OR_FALSIFIED"
    REPORT["error"] = {"type": type(exc).__name__, "message": str(exc)[:400]}

(OUT / "original-handler-probe-receipt.json").write_text(
    json.dumps(REPORT, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps({
    "verdict": REPORT["verdict"], "count": len(REPORT["cases"]),
    "full_handler_proven": REPORT["full_original_handler_execution_proven"],
    "unique_first_pcs": sorted(set(
        x["observation"]["first_pc"] for x in REPORT["cases"])),
    "error": REPORT.get("error"),
}))
sys.exit(0 if REPORT["verdict"] ==
         "PASS_BOUNDED_HANDLER_INSTRUCTION_EXECUTION_WITH_UNRESOLVED_ABI" else 1)
