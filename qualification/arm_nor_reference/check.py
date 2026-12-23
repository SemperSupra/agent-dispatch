#!/usr/bin/env python3
"""Independent oracle for two isolated read-only generic CFI witnesses."""
import hashlib
from pathlib import Path
import re
import sys

CASES = (
    ("positive", b"GENERIC-QEMU-NOR-READONLY-V1", True),
    ("negative", b"GENERIC-QEMU-NOR-READONLY-X1", False),
)

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def expected_hash(marker):
    return hashlib.sha256(marker + b"\xff" * (64 * 1024 * 1024 - len(marker))).hexdigest()

def validate(rows, positive):
    lines = [line for line in rows if line.startswith("NOR_")]
    require(len(lines) >= 2, "missing guest evidence")
    m = re.fullmatch(r"NOR_ENUM (mtd[0-9]+) 134217728", lines[1])
    require(m is not None, "aggregate geometry")
    dev = m.group(1)
    expected = [
        "NOR_GUEST_READY", f"NOR_ENUM {dev} 134217728",
        f"NOR_BANK_CHECK {dev} 0 1 0",
        f"NOR_BANK_CHECK {dev} 1 1 {int(positive)}",
    ]
    if positive:
        expected += [f"NOR_READONLY_WITNESS {dev} 134217728 bank1",
                     "NOR_DISCOVERY_COUNTS 1 1", "NOR_DISCOVERY_PASS"]
    else:
        expected += ["NOR_DISCOVERY_COUNTS 1 0",
                     "NOR_DISCOVERY_HOLD no_unique_readonly_witness"]
    require(lines == expected, "missing, duplicate, reordered or contradictory evidence")

def verify(root):
    for case, marker, positive in CASES:
        expected = expected_hash(marker)
        before = (root / f"{case}-before.log").read_text().split()[0]
        after = (root / f"{case}-after.log").read_text().split()[0]
        require(before == after == expected, f"{case}: backing integrity")
        require((root / f"{case}-qemu-exit.log").read_text().strip() == "0",
                f"{case}: QEMU exit")
        rows = (root / f"{case}-serial.log").read_text(errors="replace").splitlines()
        validate(rows, positive)
        print(f"INDEPENDENT_REFERENCE_NOR_{'DISCOVERY' if positive else 'NEGATIVE'}_PASS",
              expected, flush=True)

if __name__ == "__main__":
    try:
        verify(Path(sys.argv[1]))
    except (OSError, ValueError, IndexError) as exc:
        print("HOLD", exc, file=sys.stderr)
        sys.exit(1)
