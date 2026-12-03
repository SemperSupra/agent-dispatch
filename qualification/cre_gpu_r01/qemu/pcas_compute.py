#!/usr/bin/env python3
"""Check the source-pinned QEMU Compute B candidate in fixed synthetic RAM."""

import argparse
import hashlib
import json
from pathlib import Path

from pcas_baseline import CODE, DONOR_REVISION, PTE, QMD, RESULT, SENTINEL, fixture, require, run_trial


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--sha256", required=True, help="SHA-256 from the candidate build receipt")
    args = parser.parse_args()
    binary = args.binary.resolve()
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    require(digest == args.sha256, "candidate binary disagrees with the expected build digest")
    output = args.output.resolve()
    output.mkdir()

    descriptor = "descriptor_fetch va=0x5000"
    instruction = "instruction_fetch va=0x6008"
    success = (descriptor, instruction, "operand_fetch va=0x7008", "result_write va=0x7000")
    arms = (
        ("plain", 0x0AE, 2, None, SENTINEL, ("refused_signal va=0x0",)),
        ("valid", 0x0AF, 2, None, 1, success),
        ("changed_operand", 0x0AF, 4, None, 3, success),
        ("bad_qmd", 0x0AF, 2, (QMD + 72, 0x10016), SENTINEL,
         (descriptor, "refused_descriptor va=0x5000")),
        ("bad_instruction", 0x0AF, 2, (CODE + 12, 0), SENTINEL,
         (descriptor, instruction, "refused_instruction va=0x6008")),
        ("read_only_result", 0x0AF, 2, (PTE + 7 * 8, ((RESULT >> 12) << 4) | 5), SENTINEL,
         (descriptor, instruction, "operand_fetch va=0x7008", "refused_result_dma va=0x7000")),
    )
    observations = {}
    for label, method, right, mutation, expected, markers in arms:
        words = fixture(method)
        words[RESULT + 8] = 0xFFFFFFFF
        words[RESULT + 12] = right
        if mutation is not None:
            address, word = mutation
            words[address] = word
        observations[label] = run_trial(binary, method, output, words=words,
                                        expected_result=expected, label=label,
                                        fixture_mode=True, expected_markers=markers)

    observations["disabled"] = run_trial(binary, 0x0AF, output, label="disabled")
    receipt = {"donor_revision": DONOR_REVISION, "binary_sha256": digest,
               "scope": "QTest-only fixture-owned result export", "arms": observations}
    (output / "pcas-compute.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
