#!/usr/bin/env python3
"""Public, independently authored synthetic ARM startup and framing fixture.

Exercises a test-only record round trip with the existing public parser.
The framing's checksum and trailing bytes are intentionally test placeholders:
this is NOT a valid vendor loader image and must never be sent to a device.
No vendor firmware input, host driver, radio or RF behavior is exercised.
"""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import unicorn
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_LITTLE_ENDIAN
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_FETCH_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cre_wrt_r11" / "sd8887"))
from segments import parse

SOURCE = """/* SPDX-License-Identifier: Apache-2.0 */
/* Independent synthetic CPU-local reset and stack self-check. No hardware IO. */
.syntax unified
.cpu cortex-a9
.arm
.text
.global _start
.global done
_start:
    ldr pc, [pc, #0x1c]
    .org 0x24
    .word reset
    .org 0x40
reset:
    ldr sp, =0x20001000
    mov r0, #0x5a
    push {r0}
    pop {r1}
    cmp r0, r1
    bne fail
    ldr r2, =0x20002000
    str r1, [r2]
    b done
fail:
    b fail
done:
    b done
    .ltorg
.section .note.GNU-stack,"",%progbits
"""
STACK = 0x20000000
SCRATCH = 0x20002000
TAG = 0xa0000000
OUT = Path("out-startup")
OUT.mkdir(exist_ok=True)
report = {
    "schema": "rdte.synthetic-arm-startup-framing/1",
    "claim_ceiling": "SOURCE_BUILT_SYNTHETIC_ARM_STARTUP_AND_RECORD_SHAPE_ONLY",
    "vendor_checksum_qualified": False,
    "stock_or_vendor_firmware_used": False,
    "native_sdio_loader_executed": False,
    "target_radio_isa_completeness_proven": False,
    "firmware_replaced": False,
    "f4_accepted": False,
    "physical_device_or_rf": False,
    "experiments": [],
    "verdict": "NOT_RUN",
}
def sha(data):
    return hashlib.sha256(data).hexdigest()

def compile_fixture(directory):
    d = Path(directory)
    src, obj, elf, binary = [d / name for name in ("fixture.S", "fixture.o", "fixture.elf", "fixture.bin")]
    src.write_text(SOURCE, encoding="utf-8")
    commands = [
        ["arm-none-eabi-as", "-mcpu=cortex-a9", "-o", str(obj), str(src)],
        ["arm-none-eabi-ld", "-Ttext=0", "-e", "_start", "-o", str(elf), str(obj)],
        ["arm-none-eabi-objcopy", "-O", "binary", str(elf), str(binary)],
    ]
    for cmd in commands:
        subprocess.run(cmd, check=True, timeout=30, capture_output=True)
    symbols = subprocess.check_output(["arm-none-eabi-nm", str(elf)], text=True, timeout=10)
    done = int(next(line.split()[0] for line in symbols.splitlines() if line.split()[-1] == "done"), 16)
    return binary.read_bytes(), done

def execute(blob, done, *, rebase, stack, scratch):
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    start = 0 if rebase else TAG
    u.mem_map(start, 0x1000)
    u.mem_write(start, blob)
    if stack:
        u.mem_map(STACK, 0x1000)
    if scratch:
        u.mem_map(SCRATCH, 0x1000)
    faults = []
    count = [0]
    def code(uc, address, size, user):
        count[0] += 1
    def fault(uc, access, addr, size, value, user):
        faults.append({"address": hex(addr), "width": size, "access": access})
        return False
    u.hook_add(UC_HOOK_CODE, code)
    u.hook_add(UC_HOOK_MEM_FETCH_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED, fault)
    before = list(u.mem_regions())
    error = None
    try:
        u.emu_start(start, done, timeout=500_000, count=64)
    except UcError as ex:
        error = type(ex).__name__
    return {
        "pc": hex(u.reg_read(UC_ARM_REG_PC)), "sp": hex(u.reg_read(UC_ARM_REG_SP)),
        "completed": u.reg_read(UC_ARM_REG_PC) == done and not faults and error is None,
        "scratch_value": struct.unpack("<I", bytes(u.mem_read(SCRATCH, 4)))[0] if scratch else None,
        "faults": faults, "instruction_count": count[0], "error": error,
        "map_unchanged": before == list(u.mem_regions()),
    }

def main():
    assert unicorn.__version__ == "2.1.4"
    report["toolchain"] = subprocess.check_output(["arm-none-eabi-as", "--version"], text=True).splitlines()[0]
    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        image, done = compile_fixture(a)
        second, second_done = compile_fixture(b)
    assert image == second and done == second_done
    assert 0 < len(image) < 4096 and done < len(image)
    report["independent_source_sha256"] = sha(SOURCE.encode())
    report["reproducible_binary_sha256"] = sha(image)
    report["binary_size"] = len(image)
    report["reset_completion_offset"] = hex(done)
    # This is deliberately not a loader-admissible vendor image. The test only
    # establishes parser shape and CPU-local mapping on independently built bytes.
    header = struct.pack("<IIII", 1, TAG, len(image) + 4, 0)
    end = struct.pack("<IIII", 4, 0, 0, 0)
    frame = header + image + b"TEST" + end
    groups, markers, counts = parse(frame)
    assert groups == [[(TAG, image)]] and markers == [] and dict(counts) == {1: 1, 4: 1}
    malformed = {
        "missing_terminal": frame[:-16],
        "truncated_payload": header + image[:-1],
        "extra_tail": frame + b"x",
        "unsupported_type": struct.pack("<I", 9) + frame[4:],
        "invalid_load_length": frame[:8] + struct.pack("<I", 3) + frame[12:],
    }
    for label, bad in malformed.items():
        try:
            parse(bad)
        except ValueError:
            report["experiments"].append({"case": label, "rejected": True})
        else:
            raise AssertionError("malformed fixture accepted: " + label)
    for label, rebase, stack, scratch in (
        ("rebased_startup", True, True, True),
        ("raw_tag_negative", False, True, True),
        ("missing_stack_negative", True, False, True),
        ("missing_scratch_negative", True, True, False),
    ):
        result = execute(groups[0][0][1], done, rebase=rebase, stack=stack, scratch=scratch)
        report["experiments"].append({"case": label, "result": result})
        assert result["map_unchanged"]
        if label == "rebased_startup":
            assert result["completed"] and result["scratch_value"] == 0x5a and result["sp"] == hex(STACK+0x1000)
        else:
            assert not result["completed"] and len(result["faults"]) == 1 and result["error"] == "UcError"
            assert result["scratch_value"] in (0, None)
    report["verdict"] = "PASS_SYNTHETIC_SOURCE_BUILT_STARTUP_AND_PARSER_SHAPE"

try:
    main()
except Exception as exc:
    report["verdict"] = "BLOCKED_OR_FALSIFIED"
    report["error"] = {"type": type(exc).__name__, "detail": str(exc)[:300]}
(OUT / "startup-receipt.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
print(json.dumps(report, sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
