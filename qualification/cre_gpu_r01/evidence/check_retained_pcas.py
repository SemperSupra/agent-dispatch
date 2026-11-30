#!/usr/bin/env python3
"""Validate the retained hosted Tegra PCAS QTest artifact without executing it."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import zipfile


ARTIFACT_ID = 15396137035
ARCHIVE_SIZE = 49394
ARCHIVE_SHA256 = "67783fd6627c6fa2f2ebac4142503484f295258bfc03e1e6bff1f81453569bf7"
COMPUTE_RECEIPT = "qtest/pcas-compute.json"
COMPUTE_SHA256 = "bc70bb69624dec504a5db3b478ad68a9a3dbf52bd683220774f48db5583a4558"
BUILD = {
    "donor_revision": "1e835d58bbf9ad818047ceba2257f1dcbda3911b",
    "fixture_revision": "7af160488d21eacbdb6c17f68b35865e4931593d",
    "workflow_checkout": "8c271b7fbbf9985f197a70db1b1a6ca8084fa698",
    "binary_sha256": "7af1486ec55d75d6fa8383bc00e815ad0e29ccfcc0800805d836d80464857371",
}
INPUT_BLOBS = {
    "qualification/cre_gpu_r01/qemu/pcas_baseline.py": "a96af6e9daccfcfc345720484506485567565e6e",
    "qualification/cre_gpu_r01/qemu/pcas_compute.py": "c1c1f1f1e555c2bef5d931e587dbd859e300eed8",
    "qualification/cre_gpu_r01/qemu/pcas_fixture.inc": "00aefda17413dd092952b16c73367a922b601e91",
    "qualification/cre_gpu_r01/qemu/prepare_compute_donor.py": "81b478c26e6f2c64c683358d5c2a474be50a9d2a",
    "qualification/cre_jfl_r3/patches/0001-qemu-9.2-gcc-const-correctness.patch": "b640556a314055cf259c268e06a4bb98e6d28ee5",
}
GPU_SOURCE = (
    "gpu.c sha256=9c6f7d601fca600479657d693c92a092664fdbbbc808c84cd33167437019b7bb\n"
    "cre_pcas_fixture.inc sha256=03a03f0e02ce3111200e236f1e8acae79a52a95aa47d33f373a9dd7d7bd092e6\n"
)

SENTINEL = 0xD15CA4D0
CONTROL = 0x80007000
RESULT = 0x8000A000
FIFO_GET = 0x58000088
FIFO_PUT = 0x5800008C
SIGNAL = 0x8000601C
SEM_VALUE = 0xBEEFCAFE
FETCH_QMD = "descriptor_fetch va=0x5000"
FETCH_CODE = "instruction_fetch va=0x6008"
FETCH_OPERANDS = "operand_fetch va=0x7008"
WRITE_RESULT = "result_write va=0x7000"
SUCCESS = (FETCH_QMD, FETCH_CODE, FETCH_OPERANDS, WRITE_RESULT)
ARMS = {
    "plain": (SENTINEL, ("refused_signal va=0x0",), {SIGNAL: 0x800340AE}),
    "valid": (1, SUCCESS, {}),
    "changed_operand": (3, SUCCESS, {RESULT + 12: 4}),
    "bad_qmd": (SENTINEL, (FETCH_QMD, "refused_descriptor va=0x5000"), {0x80008048: 0x10016}),
    "bad_instruction": (SENTINEL, (FETCH_QMD, FETCH_CODE, "refused_instruction va=0x6008"),
                        {0x8000900C: 0}),
    "read_only_result": (SENTINEL, (FETCH_QMD, FETCH_CODE, FETCH_OPERANDS, "refused_result_dma va=0x7000"),
                         {0x80004038: 0x8000A5}),
    "disabled": (SENTINEL, None, {}),
}
BUILD_FILES = {
    "QEMU-LICENSE.txt", "build-identity.json", "build.log", "compiler-version.txt", "configure.log",
    "donor-commit.txt", "executable-ldd.txt", "executable-sha256.txt", "fixture-source.txt",
    "input-git-blobs.txt", "os-release.txt", "python-version.txt", "upstream-compatibility.diff",
    "workflow-checkout.txt",
}
MEMBERS = BUILD_FILES | {COMPUTE_RECEIPT} | {f"qtest/{name}-qtest.json" for name in ARMS} | {
    f"qtest/{name}-device.log" for name in ARMS if name != "disabled"
}
BASE_ARGS = ["-machine", "tegrax1", "-m", "1024", "-audio", "driver=none", "-nodefaults",
             "-display", "none", "-serial", "none", "-monitor", "none", "-S", "-qtest", "stdio"]
REQUEST = re.compile(r"(readl|writel) 0x([0-9a-f]{8})(?: 0x([0-9a-f]{8}))?")
READ_REPLY = re.compile(r"OK 0x00000000([0-9a-f]{8})")
RAW_LINE = re.compile(r"\[([RSI]) \+([0-9]{1,10})\.([0-9]{6})\] (.+)")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def unique_json(data):
    def object_pairs(pairs):
        decoded = {}
        for key, value in pairs:
            require(key not in decoded, f"duplicate JSON field {key!r}")
            decoded[key] = value
        return decoded

    return json.loads(data, object_pairs_hook=object_pairs)


def read_archive(path):
    with path.open("rb") as source:
        raw = source.read(ARCHIVE_SIZE + 1)
    require(len(raw) == ARCHIVE_SIZE and digest(raw) == ARCHIVE_SHA256,
            f"ZIP length or SHA-256 differs from retained artifact {ARTIFACT_ID}")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = archive.infolist()
        require(len(members) == len(MEMBERS) and set(archive.namelist()) == MEMBERS,
                "ZIP member set differs from retained artifact")
        require(sum(member.file_size for member in members) <= 400000, "ZIP unpacked size exceeds fixture scope")
        return {member.filename: archive.read(member) for member in members}


def exchange(request, reply):
    require(type(request) is str and type(reply) is str, "QTest request and reply must both be strings")
    match = REQUEST.fullmatch(request)
    require(match is not None, f"unexpected QTest request {request!r}")
    verb, address, write_word = match.groups()
    if verb == "writel":
        require(write_word is not None and reply == "OK", f"invalid QTest write pair {request!r}, {reply!r}")
        return (verb, int(address, 16), int(write_word, 16))
    value = READ_REPLY.fullmatch(reply)
    require(write_word is None and value is not None, f"invalid QTest read pair {request!r}, {reply!r}")
    return (verb, int(address, 16), int(value[1], 16))


def compare_raw_pairs(lines, events):
    """Require a contiguous paired QTest raw suffix followed by one terminal CLOSE."""
    records = []
    previous = -1
    for line in lines:
        match = RAW_LINE.fullmatch(line)
        require(match is not None, f"unrecognized QTest raw record {line!r}")
        kind, seconds, micros, text = match.groups()
        timestamp = int(seconds) * 1_000_000 + int(micros)
        require(timestamp >= previous, "QTest raw clock moved backwards")
        previous = timestamp
        records.append((kind, text))

    require(len(records) > 1 and records[-1] == ("I", "CLOSED") and len(records) % 2 == 1,
            "QTest raw suffix must end in CLOSED after complete request/reply pairs")
    pairs = []
    for index in range(0, len(records) - 1, 2):
        (request_kind, request), (reply_kind, reply) = records[index:index + 2]
        require((request_kind, reply_kind) == ("R", "S"), "QTest raw request/reply order or closure differs")
        exchange(request, reply)
        pairs.append([request, reply])
    require(pairs == events[-len(pairs):], "QTest raw pairs disagree with the structured suffix")
    return len(pairs)


def verify_raw_tail(raw, events, fence_size):
    require(type(raw) is str and len(raw) == 5000 and raw.endswith("\n"), "unexpected QTest tail framing")
    fragment, *lines = raw.splitlines()
    count = compare_raw_pairs(lines, events)
    require(fence_size <= count < len(events), "QTest raw suffix does not cover the entire terminal fence")
    preceding_reply = events[-count - 1][1]
    require(fragment == preceding_reply.removeprefix("OK ") and fragment != preceding_reply,
            "QTest raw tail does not begin with the expected clipped reply")
    return count


def verify_arm(files, name, result_word, stages):
    trace = unique_json(files[f"qtest/{name}-qtest.json"])
    require(type(trace) is dict and set(trace) == {"argv", "method", "events", "exit", "stderr_tail"},
            "QTest record fields differ")
    method = 0xAE if name == "plain" else 0xAF
    require(type(trace["method"]) is int and trace["method"] == method, "QTest method differs")
    require(type(trace["exit"]) is int and trace["exit"] == 0, "QTest did not record integer exit zero")
    base = "/home/runner/work/_temp/cre-pcas"
    expected_argv = [base + "/donor/build/qemu-system-aarch64", *BASE_ARGS]
    if stages is not None:
        expected_argv += ["-d", "guest_errors", "-D", f"{base}/evidence/qtest/{name}-device.log"]
    require(trace["argv"] == expected_argv, "QTest artifact invocation unexpectedly changed")

    events = trace["events"]
    count = 225 if name == "disabled" else 229
    require(type(events) is list and len(events) == count, "QTest structured exchange count differs")
    require(all(type(pair) is list and len(pair) == 2 for pair in events), "malformed QTest structured exchange")
    words = [exchange(*pair) for pair in events]
    require(words[0] == ("readl", 0x57000000, 0x12B000A1), "unexpected Tegra reset identity")
    fence = [
        ("writel", 0x57800000, 0x80080001), ("writel", FIFO_PUT, 1),
        ("readl", CONTROL, 0), ("readl", RESULT, SENTINEL),
        ("writel", FIFO_PUT, 0), ("writel", 0x57002254, 0x10000000), ("writel", FIFO_PUT, 1),
        ("readl", RESULT - 4, SENTINEL), ("readl", RESULT, result_word), ("readl", RESULT + 4, SENTINEL),
        ("readl", CONTROL, SEM_VALUE), ("readl", FIFO_GET, 1),
    ]
    require(words[-len(fence):] == fence, "QTest trigger order, final result, guards, or control differ")
    staged = {}
    preceding_address = -1
    staging = words[1:-len(fence)]
    for (verb, address, value), readback in zip(staging[::2], staging[1::2], strict=True):
        require(verb == "writel" and address > preceding_address and readback == ("readl", address, value),
                "QTest staging needs distinct ordered writes with exact readbacks")
        preceding_address = address
        staged[address] = value

    raw_count = verify_raw_tail(trace["stderr_tail"], events, len(fence))
    result = {"control": words[-2][2], "fifo_get": words[-1][2],
              "result_words": [row[2] for row in words[-5:-2]]}
    if stages is not None:
        lines = files[f"qtest/{name}-device.log"].decode().splitlines()
        prelude = [f"[ARM]arm_set_cpu_off: CPU {index} is already off" for index in range(6)]
        require(lines == prelude + [f"CRE_PCAS_FIXTURE event={stage}" for stage in stages],
                "producer device-stage sequence differs or has unrecognized records")
        result["device_markers"] = list(stages)
    coverage = {
        "structured_pairs": len(events),
        "raw_pairs_reconciled": raw_count,
        "raw_prefix_unavailable_pairs": len(events) - raw_count,
        "device_marker_log_present": stages is not None,
        "ordered_raw_terminal": "request_reply_closed",
        "recorded_exit": trace["exit"],
    }
    return result, staged, coverage


def validate_files(files):
    require(set(files) == MEMBERS, "retained artifact member set differs")
    require(unique_json(files["build-identity.json"]) == BUILD, "candidate build pins differ")
    for filename, expected in (
        ("donor-commit.txt", BUILD["donor_revision"] + "\n"),
        ("workflow-checkout.txt", BUILD["workflow_checkout"] + "\n"),
        ("executable-sha256.txt", BUILD["binary_sha256"] + "  qemu-system-aarch64\n"),
        ("fixture-source.txt", GPU_SOURCE),
        ("input-git-blobs.txt", "".join(f"{blob}  {path}\n" for path, blob in INPUT_BLOBS.items())),
    ):
        require(files[filename].decode() == expected, f"recorded build evidence differs for {filename}")

    raw_receipt = files[COMPUTE_RECEIPT]
    require(digest(raw_receipt) == COMPUTE_SHA256, "compute receipt SHA-256 differs")
    computed, staged, coverage = {}, {}, {}
    for name, (word, markers, _) in ARMS.items():
        try:
            computed[name], staged[name], coverage[name] = verify_arm(files, name, word, markers)
        except ValueError as error:
            raise ValueError(f"{name}: {error}") from error

    for address, value in {
        SIGNAL: 0x800340AF, 0x80008048: 0x10017, 0x8000900C: 0x5C100000, 0x80004038: 0x8000A1,
        CONTROL: 0, RESULT - 4: SENTINEL, RESULT: SENTINEL, RESULT + 4: SENTINEL,
        RESULT + 8: 0xFFFFFFFF, RESULT + 12: 2,
    }.items():
        require(staged["valid"].get(address) == value, "valid QTest arm does not match fixture control words")
    for name, (_, _, delta) in ARMS.items():
        expected = staged["valid"] | delta
        if name == "disabled":
            del expected[RESULT + 8], expected[RESULT + 12]
        require(staged[name] == expected, f"{name}: staged arm differs beyond its declared mutation")

    receipt = {"donor_revision": BUILD["donor_revision"], "binary_sha256": BUILD["binary_sha256"],
               "scope": "QTest-only fixture-owned result export", "arms": computed}
    require(json.dumps(unique_json(raw_receipt), sort_keys=True) == json.dumps(receipt, sort_keys=True),
            "stored compute receipt disagrees with reconciled trace observations")
    return {
        "validation": "semantic_checks_only",
        "scope": "retained hosted stopped-machine QTest fixture evidence",
        "build": BUILD,
        "binary_present": False,
        "binary_pins_reconciled": True,
        "compute_receipt_sha256": COMPUTE_SHA256,
        "qtest_observations": {name: {key: value for key, value in arm.items() if key != "device_markers"}
                               for name, arm in computed.items()},
        "device_reported_stages": {name: arm.get("device_markers") for name, arm in computed.items()},
        "coverage": coverage,
        "earlier_raw_capture_available": False,
        "whole_capture_loss": "unknown",
        "cross_log_time_alignment": "unknown",
        "execution_incarnation": "unknown",
        "physical_execution": "unverified",
        "live_admission_authority": False,
        "actuation_authority": False,
    }


def validate_archive(path):
    report = validate_files(read_archive(path))
    return {"artifact": {"id": ARTIFACT_ID, "sha256": ARCHIVE_SHA256, "size_bytes": ARCHIVE_SIZE,
                         "archive_digest_matched": True, "cryptographic_provenance_authenticated": False},
            **report, "validation": "pass", "observation_attribution": "retained_archive_member"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help=f"exact downloaded ZIP for public artifact {ARTIFACT_ID}")
    args = parser.parse_args()
    try:
        result = validate_archive(args.archive)
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        print(f"retained PCAS evidence refused: {error}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write((json.dumps(result, indent=2) + "\n").encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
