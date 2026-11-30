"""Validate diagnostics receipt shape and expected run identity on the host.

A matching receipt is not independent proof of guest identity, actual effects,
launcher admission, process cleanup, VM teardown, or desktop control. Those
observations remain the responsibility of each provider's evidence gate.
"""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys


MAX_BYTES = 4096
SCHEMA = "winbot-portable-guest/v1"
IDENTITIES = ("nonce", "payload_sha256", "drain_sha256")
REQUIRED_TRUE = ("windows_guest_api_pass", "api_process_stopped", "job_drain_pass")
REQUIRED_FALSE = ("desktop_control_accepted", "provider_accepted")
FIELDS = frozenset(("schema", "first_failure", *IDENTITIES, *REQUIRED_TRUE, *REQUIRED_FALSE))


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("DUPLICATE_KEY")
        obj[key] = value
    return obj


def reject_constant(_):
    raise ValueError("NONFINITE_JSON")


def classify(raw, nonce, payload_sha256, drain_sha256):
    expected = (nonce, payload_sha256, drain_sha256)
    if not all(isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v) for v in expected):
        return "INVALID_EXPECTATION"
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
        return "INVALID_RECEIPT_SIZE"
    try:
        receipt = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                             parse_constant=reject_constant)
    except (UnicodeError, ValueError, RecursionError):
        return "INVALID_RECEIPT_JSON"
    if not isinstance(receipt, dict) or set(receipt) != FIELDS or receipt["schema"] != SCHEMA:
        return "INVALID_RECEIPT_SCHEMA"
    if any(receipt[key] != value for key, value in zip(IDENTITIES, expected)):
        return "IDENTITY_MISMATCH"
    if any(receipt[key] is not False for key in REQUIRED_FALSE):
        return "OVERCLAIMED_CAPABILITY"
    if receipt["first_failure"] is not None:
        return "GUEST_REPORTED_FAILURE"
    if any(receipt[key] is not True for key in REQUIRED_TRUE):
        return "INCOMPLETE_DIAGNOSTICS"
    return "DIAGNOSTIC_RECEIPT_MATCHED_INDEPENDENT_EVIDENCE_REQUIRED"


def read_linux_receipt(path):
    """Read at most MAX_BYTES + 1 through no-follow, pinned descriptors."""
    path = path.absolute()
    if len(path.parts) < 2 or ".." in path.parts:
        raise OSError("UNSAFE_RECEIPT_PATH")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    directory_flags = flags | os.O_DIRECTORY

    parent = os.open(path.anchor, directory_flags)
    try:
        for name in path.parts[1:-1]:
            child = os.open(name, directory_flags, dir_fd=parent)
            os.close(parent)
            parent = child
        descriptor = os.open(path.name, flags, dir_fd=parent)
        try:
            before = os.fstat(descriptor)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise OSError("RECEIPT_NOT_SINGLE_LINK_REGULAR_FILE")
            with os.fdopen(descriptor, "rb", closefd=False) as stream:
                raw = stream.read(MAX_BYTES + 1)
            after = os.fstat(descriptor)
            if any(getattr(before, field) != getattr(after, field) for field in (
                "st_dev", "st_ino", "st_mode", "st_nlink", "st_size",
                "st_mtime_ns", "st_ctime_ns",
            )) or len(raw) != min(before.st_size, MAX_BYTES + 1):
                raise OSError("RECEIPT_CHANGED_DURING_READ")
            return raw
        finally:
            os.close(descriptor)
    finally:
        os.close(parent)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("receipt", type=Path)
    parser.add_argument("nonce")
    parser.add_argument("payload_sha256")
    parser.add_argument("drain_sha256")
    parser.add_argument(
        "--trusted-windows-host-receipt", action="store_true",
        help="Read only a receipt created in caller-owned Windows host scratch; "
             "not supported for untrusted provider paths",
    )
    args = parser.parse_args()
    try:
        if sys.platform.startswith("linux"):
            raw = read_linux_receipt(args.receipt)
        elif os.name == "nt" and args.trusted_windows_host_receipt:
            with args.receipt.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
        else:
            raise OSError("RECEIPT_CUSTODY_UNAVAILABLE")
        result = classify(raw, args.nonce, args.payload_sha256, args.drain_sha256)
    except OSError:
        result = "UNREADABLE_RECEIPT"
    print(json.dumps({"classification": result, "provider_accepted": False,
                      "desktop_control_accepted": False}, sort_keys=True))
    return 0 if result == "DIAGNOSTIC_RECEIPT_MATCHED_INDEPENDENT_EVIDENCE_REQUIRED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
