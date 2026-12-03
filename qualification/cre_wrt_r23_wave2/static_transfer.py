#!/usr/bin/env python3
"""Read-only static corroboration of an existing offline transfer witness.

No vendor code is emitted, executed, altered, mapped or repackaged.
The result distinguishes encoded vs runtime-dependent transfers only.
"""
import hashlib
import json
from pathlib import Path
import struct
import sys
from urllib.request import Request, urlopen

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, __version__
from capstone.arm_const import ARM_OP_IMM, ARM_OP_REG

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cre_wrt_r11" / "sd8887"))
from segments import parse

PIN = "db97edf20fadea2617805006f5230665fadc6a8c"
SHA = "ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751"
URL = f"https://raw.githubusercontent.com/kaloz/mwlwifi/{PIN}/bin/firmware/88W8964.bin"
PC = 0xe548
OBSERVED = 0xffff508c
MASK = 0xffffffff
OUT = Path("out-transfer-static")
OUT.mkdir(exist_ok=True)
report = {
    "schema": "rdte.static-transfer-corroboration/1",
    "source_commit": PIN, "source_sha256": SHA,
    "prior_public_run": 47225928700,
    "claim_ceiling": "STATIC_TRANSFER_CLASS_AND_LOADED_RANGE_COVERAGE_ONLY",
    "runtime_context_proven": False, "external_code_identity_proven": False,
    "original_handler_completed": False, "target_memory_mapped": False,
    "firmware_executed": False, "firmware_replaced": False,
    "physical_device_or_rf": False, "verdict": "NOT_RUN",
}

def classify(word, pc):
    # Independent ARM encoding predicate and displacement arithmetic.
    # No raw instruction bytes, operands, or register values are retained.
    if word & 0xfe000000 == 0xfa000000:
        displacement = ((word & 0xffffff) << 2) | ((word >> 23) & 2)
        if displacement & (1 << 25):
            displacement -= 1 << 26
        independent = ("IMMEDIATE", (pc + 8 + displacement) & MASK)
    elif word & 0x0ffffff0 == 0x012fff30 and word >> 28 != 0xf:
        independent = ("REGISTER", None)
    else:
        raise ValueError("not a supported ARM BLX encoding")
    cs = Cs(CS_ARCH_ARM, CS_MODE_ARM | CS_MODE_LITTLE_ENDIAN)
    cs.detail = True
    instructions = list(cs.disasm(struct.pack("<I", word), pc, count=1))
    if len(instructions) != 1 or instructions[0].mnemonic != "blx":
        raise ValueError("independent decoder disagreement")
    operand = instructions[0].operands[0]
    decoded = (
        ("IMMEDIATE", operand.imm & MASK) if operand.type == ARM_OP_IMM
        else ("REGISTER", None) if operand.type == ARM_OP_REG
        else ("UNKNOWN", None)
    )
    if independent != decoded:
        raise ValueError("transfer operand class or target disagreement")
    return independent

def record_cover(records, start, length):
    end = start + length
    if end > 1 << 32 or length <= 0:
        return []
    return [(addr, data) for addr, data in records if addr <= start and end <= addr + len(data)]

def main():
    if __version__ != "5.0.3":
        raise ValueError("Capstone version mismatch")
    assert classify(0xfa000000, 0x10000) == ("IMMEDIATE", 0x10008)
    assert classify(0xfb000000, 0x10000) == ("IMMEDIATE", 0x1000a)
    assert classify(0xfaffffff, 0x10000) == ("IMMEDIATE", 0x10004)
    assert classify(0xe12fff30, 0x10000) == ("REGISTER", None)
    try:
        classify(0xe1a00000, 0x10000)
    except ValueError:
        pass
    else:
        raise AssertionError("nontransfer control admitted")
    assert len(record_cover([(0x1000,b"ABCD")],0x1000,4)) == 1
    assert not record_cover([(0x1000,b"ABCD")],0x1002,4)
    report["synthetic_controls_passed"] = 7
    with urlopen(Request(URL, headers={"User-Agent":"rdte-static-transfer/1"}),timeout=45) as stream:
        image = stream.read(451041)
    if len(image) != 451040 or hashlib.sha256(image).hexdigest() != SHA:
        raise ValueError("source identity mismatch")
    groups, splits, counts = parse(image)
    if len(groups) != 1 or splits or counts[1] != 855:
        raise ValueError("unexpected record framing")
    records = groups[0]
    covers = record_cover(records, PC, 4)
    if len(covers) != 1:
        raise ValueError("transfer instruction bytes not uniquely covered")
    addr, data = covers[0]
    classification, predicted = classify(struct.unpack_from("<I", data, PC-addr)[0], PC)
    report["transfer_class"] = classification
    report["instruction_source_unique"] = True
    report["load_records"] = len(records)
    report["observed_destination_covered_by_loaded_record"] = bool(record_cover(records, OBSERVED, 2))
    report["static_destination_matches_prior_witness"] = None if predicted is None else predicted == OBSERVED
    report["runtime_register_provenance_required"] = predicted is None
    if predicted is not None and predicted != OBSERVED:
        raise AssertionError("prior dynamic and static observations disagree")
    report["verdict"] = "PASS_STATIC_CLASSIFICATION_NO_RUNTIME_ADMISSION"

try:
    main()
except Exception as ex:
    report["verdict"] = "BLOCKED_OR_FALSIFIED"
    report["error"] = {"type":type(ex).__name__, "detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
