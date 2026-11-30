#!/usr/bin/env python3
"""WRT F3 research: compile own ARM dispatcher, execute real driver-layout packets.

The original Marvell code executes in-memory only as a scoped BBP helper oracle.
Full original HostCmd handler/status/finalizer/PCIe behavior is NOT claimed.
Only independently authored ELF/BIN, derived metadata and source hash may persist.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
from urllib.request import Request, urlopen

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED
from unicorn import UC_MEM_READ, UC_MEM_WRITE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_PC

PIN = "db97edf20fadea2617805006f5230665fadc6a8c"
DRIVER_BASE = f"https://raw.githubusercontent.com/kaloz/mwlwifi/{PIN}/"
FW_URL = DRIVER_BASE + "bin/firmware/88W8964.bin"
FW_SIZE = 451040
FW_SHA = "ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751"
ROOT = Path(os.getenv("WRT_R21_OUT", "/tmp/wrt-r21")).resolve()
ROOT.mkdir(parents=True, exist_ok=True)
SRC = Path(__file__).with_name("hostcmd-bbp.S")
START = 0x10000
PACKET = 0x90000000
STACK = 0x80000000
PAGE = 0xA0004000
MMIO = 0xA000420C
STOP = 0xF0000000
REPORT = {
    "schema": "wrt3200.f3-hostcmd-source-built-candidate/1",
    "claim_ceiling": "F3_PARTIAL_SOURCE_BUILT_PACKET_HELPER_NO_NATIVE_TRANSPORT",
    "target": "WRT3200ACM primary Marvell 88W8964 firmware, radio instance not distinguished",
    "upstream_mwlwifi_git_commit": PIN,
    "original_radio_firmware_sha256": FW_SHA,
    "original_radio_firmware_size": FW_SIZE,
    "author_candidate_has_no_vendor_executable_bytes": True,
    "full_hostcmd_original_handler_differential_proven": False,
    "native_mwlwifi_driver_executed": False,
    "source_declared_driver_layout_checked": False,
    "original_88w8964_helper_instructions_executed": False,
    "independent_armv7_dispatcher_executed": False,
    "firmware_loader_image_built": False,
    "pci_doorbell_completion_irq_proven": False,
    "real_radio_or_router_executed": False,
    "rf_or_calibration_affected": False,
    "generated_full_firmware": False,
    "actual_cre_runtime_connected": False,
    "verdict": "NOT_RUN",
    "cases": [],
    "unknowns": [
        "original 0x37f58 host-command handler calling ABI and finalizer/status mutation",
        "original handler response payload mutation and post-handler result",
        "PCIe physical command-ring DMA, IRQ and timeout effects",
        "firmware load/image/startup and both physical 88W8964 instances",
        "RF/baseband behavior, regulatory calibration and steady-state services",
    ],
}


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def run(cmd: list[str]) -> str:
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, timeout=45, check=False)
    if result.returncode:
        raise RuntimeError(f"{cmd[0]} failed: {result.stderr[-450:]}")
    return result.stdout


def get_bytes(url: str, maximum: int) -> bytes:
    with urlopen(Request(url, headers={"User-Agent": "wrt-r21-independent-f3/1"}),
                 timeout=45) as response:
        data = response.read(maximum + 1)
    if not data or len(data) > maximum:
        raise ValueError("bounded upstream content size invalid")
    return data


def check_actual_driver_sources() -> None:
    sources = {}
    for name in ("hif/hostcmd.h", "hif/fwcmd.c", "hif/pcie/pcie.c"):
        sources[name] = get_bytes(DRIVER_BASE + name, 160000)
    header = sources["hif/hostcmd.h"].decode("utf-8")
    fwcmd = sources["hif/fwcmd.c"].decode("utf-8")
    pcie = sources["hif/pcie/pcie.c"].decode("utf-8")
    if not re.search(r"#define\s+HOSTCMD_CMD_BBP_REG_ACCESS\s+0x001a\b", header):
        raise RuntimeError("source command number mismatch")
    structure = re.search(
        r"(?s)struct hostcmd_cmd_bbp_reg_access\s*\{(.*?)\}\s*__packed\s*;", header)
    if not structure:
        raise RuntimeError("source packed BBP structure missing")
    fields = [x.strip() for x in structure.group(1).split(";") if x.strip()]
    expected = ["struct hostcmd_header cmd_hdr", "__le16 action",
                "__le16 offset", "u8 value", "u8 reserverd[3]"]
    if fields != expected:
        raise RuntimeError("source BBP packet layout changed")
    common = re.search(r"(?s)struct hostcmd_header\s*\{(.*?)\}\s*__packed\s*;", header)
    if not common:
        raise RuntimeError("source common header missing")
    rawfields = [x.strip() for x in common.group(1).split(";") if x.strip()]
    if rawfields != ["__le16 cmd", "__le16 len", "u8 seq_num",
                     "u8 macid", "__le16 result"]:
        raise RuntimeError("source HostCmd common header changed")
    caller = fwcmd.split("int mwl_fwcmd_reg_bb(", 1)
    if len(caller) != 2:
        raise RuntimeError("source BBP command caller missing")
    caller = caller[1].split("int mwl_fwcmd_reg_rf(", 1)[0]
    for fragment in (
        "pcmd->cmd_hdr.cmd = cpu_to_le16(HOSTCMD_CMD_BBP_REG_ACCESS)",
        "pcmd->cmd_hdr.len = cpu_to_le16(sizeof(*pcmd))",
        "pcmd->offset = cpu_to_le16(reg)",
        "pcmd->action = cpu_to_le16(flag)",
        "pcmd->value = *val",
        "mwl_hif_exec_cmd(hw, HOSTCMD_CMD_BBP_REG_ACCESS)",
    ):
        if fragment not in caller:
            raise RuntimeError("source BBP command caller contract changed")
    if "pcie_wait_complete(priv, 0x8000 | cmd)" not in pcie:
        raise RuntimeError("source driver PCIe response polling contract changed")
    if not re.search(r"(?s)WL_GET\s*=\s*0\s*,\s*WL_SET\s*=\s*1", header):
        raise RuntimeError("source get/set flags changed")
    if not re.search(r"#define\s+HOSTCMD_RESULT_OK\s+0x0000\b", header):
        raise RuntimeError("source success status changed")
    REPORT["driver_source_provenance"] = {
        name: {"bytes": len(data), "sha256": digest(data)}
        for name, data in sorted(sources.items())
    }
    REPORT["source_declared_driver_layout_checked"] = True
    REPORT["driver_packet_abi"] = {
        "total_bytes": 16, "cmd": "0x001a", "response_poll_word": "0x801a",
        "endian": "little", "cmd_u16": 0, "length_u16": 2,
        "sequence_u8": 4, "macid_u8": 5, "result_u16": 6,
        "action_u16": 8, "offset_u16": 10, "value_u8": 12,
        "reserved_u8x3": 13, "get_action": 0, "set_action": 1,
    }


def build_own_arm() -> tuple[bytes, dict[str, int]]:
    obj = ROOT / "source-built-hostcmd.o"
    elf = ROOT / "source-built-hostcmd.elf"
    out = ROOT / "source-built-hostcmd.bin"
    run(["arm-none-eabi-as", "-mcpu=cortex-a9", "-o", str(obj), str(SRC)])
    run(["arm-none-eabi-ld", "-e", "cre_hostcmd_bbp",
         "-Ttext=0x10000", "-o", str(elf), str(obj)])
    run(["arm-none-eabi-objcopy", "-O", "binary", str(elf), str(out)])
    symbols = {}
    for line in run(["arm-none-eabi-nm", "-n", str(elf)]).splitlines():
        m = re.fullmatch(
            r"([0-9a-fA-F]{8})\s+T\s+(cre_hostcmd_bbp|cre_bbp_read|cre_bbp_write)",
            line)
        if m:
            symbols[m.group(2)] = int(m.group(1), 16)
    if set(symbols) != {"cre_hostcmd_bbp", "cre_bbp_read", "cre_bbp_write"}:
        raise RuntimeError("source-built ARM ELF entrypoints missing")
    if symbols["cre_hostcmd_bbp"] != START:
        raise RuntimeError("unexpected ARM dispatcher link origin")
    bin_bytes = out.read_bytes()
    if not 88 <= len(bin_bytes) <= 2048:
        raise RuntimeError("unexpected independent ARM source size")
    REPORT["source_built"] = {
        "source_sha256": digest(SRC.read_bytes()),
        "source_path": "qualification/cre_wrt_r21/f3/hostcmd-bbp.S",
        "source_license": "Apache-2.0", "elf_sha256": digest(elf.read_bytes()),
        "elf_bytes": elf.stat().st_size, "binary_sha256": digest(bin_bytes),
        "binary_bytes": len(bin_bytes),
        "symbols": {k: hex(v) for k, v in sorted(symbols.items())},
    }
    return bin_bytes, symbols


def source_verified_vendor_segments() -> list[tuple[int, bytes]]:
    original = get_bytes(FW_URL, FW_SIZE + 1)
    if len(original) != FW_SIZE or digest(original) != FW_SHA:
        raise RuntimeError("original 88W8964 source hash / length mismatch")
    pos, segments, terminators = 0, [], 0
    while pos < len(original):
        if pos + 16 > len(original):
            raise RuntimeError("truncated Marvell downloader record")
        kind, address, size, unused = struct.unpack_from("<IIII", original, pos)
        if kind == 4:
            pos += 16
            terminators += 1
            break
        if kind != 1 or size < 4 or pos + 16 + size > len(original):
            raise RuntimeError("source Marvell record grammar changed")
        segments.append((address, original[pos + 16:pos + 12 + size]))
        pos += 16 + size
    if pos != len(original) or len(segments) != 855 or terminators != 1:
        raise RuntimeError("canonical original downloader framing changed")
    REPORT["original_loader_data_segments"] = len(segments)
    return segments


def make_packet(*, action: int, value: int = 0, index: int = 0x83,
                command: int = 0x001a, length: int = 16,
                reserved: tuple[int, int, int] = (0, 0, 0)) -> bytes:
    packet = struct.pack("<HHBBHHHBBBB", command, length, 0x37, 0x02,
                         0x55aa, action, index, value, *reserved)
    if len(packet) != 16:
        raise RuntimeError("incorrect host packet struct width")
    return packet


def execute(variant: str, entry: int, packet: bytes, initial: int, *,
            segments: list[tuple[int, bytes]], own: bytes,
            registers: dict[int, int] | None = None) -> dict:
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    if variant == "vendor_helper":
        u.mem_map(0x0, 0x60000)
        u.mem_map(0xD4800000, 0x20000)
        for address, data in segments:
            u.mem_write(address, data)
    elif variant == "independent_source":
        u.mem_map(START, 0x2000)
        u.mem_write(START, own)
    else:
        raise RuntimeError("unknown executable provenance")
    u.mem_map(STACK, 0x10000)
    u.mem_map(PACKET, 0x1000)
    u.mem_map(PAGE, 0x1000)
    u.mem_map(STOP, 0x1000)
    u.mem_write(PACKET, packet)
    u.mem_write(MMIO, struct.pack("<I", initial))
    core = {UC_ARM_REG_SP: STACK + 0x8000, UC_ARM_REG_LR: STOP}
    core.update(registers or {UC_ARM_REG_R0: PACKET})
    for reg, value in core.items():
        u.reg_write(reg, value)
    instructions, mmio, unmodeled = [], [], []
    def code(uc, addr, size, user):
        if len(instructions) < 30:
            instructions.append(hex(addr))
    def on_mmio(uc, access, addr, size, value, user):
        if PAGE <= addr < PAGE + 0x1000:
            event = {
                "operation": "write" if access == UC_MEM_WRITE else "read",
                "address": hex(addr), "size": size,
                "value": value if access == UC_MEM_WRITE else None,
            }
            mmio.append(event)
            if addr != MMIO or size != 4:
                unmodeled.append({"operation": "unsupported_mmio", "address": hex(addr)})
                uc.emu_stop()
    def unmapped(uc, access, addr, size, value, user):
        unmodeled.append({"operation": "unmapped", "address": hex(addr)})
        return False
    u.hook_add(UC_HOOK_CODE, code)
    u.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_mmio)
    u.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, unmapped)
    error = None
    try:
        u.emu_start(entry, STOP, timeout=1500000, count=2000)
    except Exception as exc:
        error = {"type": type(exc).__name__, "message": str(exc)[:150]}
    return {
        "variant": variant, "entry": hex(entry), "returned": u.reg_read(UC_ARM_REG_PC) == STOP,
        "return_r0": hex(u.reg_read(UC_ARM_REG_R0)),
        "packet_hex": bytes(u.mem_read(PACKET, 16)).hex(),
        "final_mmio": hex(struct.unpack("<I", u.mem_read(MMIO, 4))[0]),
        "mmio_events": mmio, "unmodeled": unmodeled, "error": error,
        "first_instructions": instructions,
    }


def validate_positive(original: dict, candidate: dict, packet: bytes,
                      action: int, initial: int, value: int) -> None:
    for result in (original, candidate):
        if not result["returned"] or result["error"] or result["unmodeled"]:
            raise RuntimeError("original/candidate helper instruction execution incomplete")
        if len(result["mmio_events"]) != 1:
            raise RuntimeError("expected one observed register event")
        if result["mmio_events"][0]["address"] != hex(MMIO):
            raise RuntimeError("incorrect BBP MMIO location")
    if original["mmio_events"] != candidate["mmio_events"]:
        raise RuntimeError("source-built BBP MMIO differs from real firmware")
    if original["final_mmio"] != candidate["final_mmio"]:
        raise RuntimeError("source-built BBP MMIO side effect differs")
    expected = bytearray(packet)
    struct.pack_into("<H", expected, 0, 0x801a)
    struct.pack_into("<H", expected, 6, 0)
    if action == 0:
        expected[12] = initial & 0xff
    if candidate["packet_hex"] != expected.hex():
        raise RuntimeError("source-built full packet response differs from driver-derived candidate")
    if candidate["return_r0"] != "0x0":
        raise RuntimeError("candidate dispatcher did not return bounded success")
    if candidate["final_mmio"] != hex(initial if action == 0 else value):
        raise RuntimeError("candidate MMIO value incompatible with source/helper")


def main() -> None:
    import unicorn
    if unicorn.__version__ != "2.1.4":
        raise RuntimeError("Unicorn runtime must match pinned 2.1.4")
    REPORT["unicorn_version"] = unicorn.__version__
    check_actual_driver_sources()
    ours, symbols = build_own_arm()
    original_segments = source_verified_vendor_segments()
    for action, value, initial in ((0, 0, 0x1b), (0, 0, 0x19b),
                                   (1, 0x9b, 0x1b), (1, 0x4f, 0x9b)):
        packet = make_packet(action=action, value=value)
        original = execute(
            "vendor_helper", 0x7bf0 if action == 0 else 0x7c14,
            packet, initial, segments=original_segments, own=ours,
            registers={UC_ARM_REG_R0: 0x83, UC_ARM_REG_R1: value,
                       UC_ARM_REG_R2: 0})
        candidate = execute("independent_source", symbols["cre_hostcmd_bbp"],
                            packet, initial, segments=original_segments, own=ours)
        validate_positive(original, candidate, packet, action, initial, value)
        REPORT["cases"].append({
            "kind": "original_helper_instruction_vs_source_built_dispatch",
            "action": action, "initial_mmio": hex(initial), "value": value,
            "real_original_helper": original,
            "candidate_full_packet": candidate, "verdict": "PASS_BOUNDED"})
    REPORT["original_88w8964_helper_instructions_executed"] = True
    REPORT["independent_armv7_dispatcher_executed"] = True
    rejects = (
        {"action": 2}, {"index": 0x82}, {"index": 0x84},
        {"command": 0x001b}, {"command": 0x801a},
        {"length": 15}, {"length": 17},
        {"reserved": (1, 0, 0)}, {"reserved": (0, 1, 0)},
        {"reserved": (0, 0, 1)},
    )
    for bad in rejects:
        for action in (0, 1):
            request = dict(action=action, value=0xa5)
            request.update(bad)
            packet = make_packet(**request)
            candidate = execute("independent_source", symbols["cre_hostcmd_bbp"],
                                packet, 0x1b, segments=original_segments, own=ours)
            if (candidate["error"] or candidate["unmodeled"] or
                    not candidate["returned"] or candidate["return_r0"] != "0xffffffff" or
                    candidate["packet_hex"] != packet.hex() or
                    candidate["final_mmio"] != "0x1b" or candidate["mmio_events"]):
                raise RuntimeError("candidate negative path failed closed")
            REPORT["cases"].append({
                "kind": "fail_closed_candidate_only", "input": request,
                "candidate": candidate, "verdict": "PASS_DENIAL"})
    REPORT["verdict"] = "PASS_PARTIAL_SOURCE_BUILT_F3_NO_NATIVE_HANDLER"
    REPORT["f3_complete"] = False


try:
    main()
except Exception as exc:
    REPORT["verdict"] = "BLOCKED_OR_FALSIFIED"
    REPORT["failure"] = {"kind": type(exc).__name__, "message": str(exc)[:700]}

(ROOT / "f3-partial-receipt.json").write_text(
    json.dumps(REPORT, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps({
    "verdict": REPORT["verdict"],
    "case_count": len(REPORT["cases"]),
    "source_sha": REPORT.get("source_built", {}).get("binary_sha256"),
    "failure": REPORT.get("failure"),
}, sort_keys=True))
sys.exit(0 if REPORT["verdict"] == "PASS_PARTIAL_SOURCE_BUILT_F3_NO_NATIVE_HANDLER" else 1)
