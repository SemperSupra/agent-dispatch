#!/usr/bin/env python3
"""Read one explicitly identified local Linux process image; no QEMU launch.

An existing admitted outer launcher must supply the exact owned PID, approved
selection and expected OS UID. This is NOT a profile admission check. It never
reads command lines, environment, guest memory, console, secrets or other PIDs.
Even a consistent result cannot prove KVM effect, guest boot or native Apps.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

SCHEMA = "truenas-outer-running-image-witness/v1"
MAX_IMAGE_BYTES = 128 * 1024 * 1024
MAX_PROC_STAT_BYTES = 4096


class WitnessError(ValueError):
    """Finite refusal without retaining raw process metadata."""


def exact_hash(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def parse_stat(raw, expected_pid):
    """Read Linux proc stat field 22 after its parenthesized comm (field 2)."""
    if type(raw) is not bytes or not raw or len(raw) > MAX_PROC_STAT_BYTES:
        raise WitnessError("STAT_UNAVAILABLE")
    marker = raw.rfind(b") ")
    if marker < 0:
        raise WitnessError("STAT_SHAPE_REFUSED")
    prefix = raw[:marker]
    first = prefix.find(b" (")
    if first < 1:
        raise WitnessError("STAT_SHAPE_REFUSED")
    try:
        pid = int(prefix[:first])
        fields = raw[marker+2:].split()
        if len(fields) < 20:
            raise WitnessError("STAT_SHAPE_REFUSED")
        if pid != expected_pid or fields[0] in (b"Z", b"X", b"x"):
            raise WitnessError("PROCESS_NOT_RUNNING")
        started = int(fields[19])
        if started <= 0:
            raise WitnessError("START_IDENTITY_REFUSED")
        return started
    except (ValueError, OverflowError) as exc:
        if isinstance(exc, WitnessError):
            raise
        raise WitnessError("STAT_SHAPE_REFUSED") from None


def read_start_ticks(pid):
    try:
        with open(f"/proc/{pid}/stat", "rb") as stream:
            raw = stream.read(MAX_PROC_STAT_BYTES + 1)
        return parse_stat(raw, pid)
    except OSError:
        raise WitnessError("PROCESS_UNAVAILABLE") from None


def hash_fd(fd):
    observed = os.fstat(fd)
    if not os.path.isfile(f"/proc/self/fd/{fd}") or observed.st_size < 1 or observed.st_size > MAX_IMAGE_BYTES:
        raise WitnessError("EXECUTABLE_SIZE_REFUSED")
    h = hashlib.sha256()
    remaining = MAX_IMAGE_BYTES + 1
    while remaining > 0:
        chunk = os.read(fd, min(1024 * 1024, remaining))
        if not chunk:
            break
        remaining -= len(chunk)
        h.update(chunk)
    if remaining == 0:
        raise WitnessError("EXECUTABLE_SIZE_REFUSED")
    return h.hexdigest(), observed


def inspect_owned_process(pid, selection, expected_uid):
    if type(pid) is not int or pid <= 0 or type(expected_uid) is not int or expected_uid < 0:
        raise WitnessError("PROCESS_BINDING_REFUSED")
    if type(selection) is not dict or selection.get("schema") != "truenas-outer-qemu-selection/v1":
        raise WitnessError("SELECTION_SCHEMA_REFUSED")
    if (selection.get("profile") != "stock" or selection.get("source") != "runner-system-package"
            or selection.get("runtime_profile_admitted") is not True
            or selection.get("guest_execution_observed") is not False
            or selection.get("cre_instrumentation_qualified") is not False
            or not exact_hash(selection.get("executable_sha256"))
            or type(selection.get("executable")) is not str
            or not selection["executable"].startswith("/")):
        raise WitnessError("PROFILE_NOT_ADMITTED")
    start = read_start_ticks(pid)
    try:
        proc = os.stat(f"/proc/{pid}")
        if proc.st_uid != expected_uid:
            raise WitnessError("PROCESS_OWNER_REFUSED")
        expected_path = Path(selection["executable"]).resolve(strict=True)
        expected = expected_path.stat()
        fd = os.open(f"/proc/{pid}/exe", os.O_RDONLY | os.O_CLOEXEC)
        try:
            actual_sha, loaded = hash_fd(fd)
            if ((loaded.st_dev, loaded.st_ino) != (expected.st_dev, expected.st_ino)
                    or actual_sha != selection["executable_sha256"]):
                raise WitnessError("RUNNING_IMAGE_MISMATCH")
            current = os.stat(f"/proc/{pid}/exe")
            if (current.st_dev, current.st_ino) != (loaded.st_dev, loaded.st_ino):
                raise WitnessError("RUNNING_IMAGE_CHANGED")
        finally:
            os.close(fd)
    except OSError:
        raise WitnessError("RUNNING_IMAGE_UNAVAILABLE") from None
    if start != read_start_ticks(pid):
        raise WitnessError("PROCESS_RESTARTED_OR_REUSED")
    # Non-reversible identity binding only; no PID/path/argv/environment retained.
    identity = hashlib.sha256(
        f"{pid}:{start}:{loaded.st_dev}:{loaded.st_ino}:{expected_uid}".encode("ascii")
    ).hexdigest()
    return {
        "schema": SCHEMA,
        "classification": "RUNNING_IMAGE_CONSISTENT_NOT_ADMITTED",
        "requested_profile": "stock",
        "process_identity_sha256": identity,
        "running_image_sha256": actual_sha,
        "running_image_matches_requested": True,
        "owner_uid_matches_requested": True,
        "process_lifetime_stable_in_sample": True,
        "running_executable_observed": True,
        "guest_boot_observed": False,
        "kvm_effect_observed": False,
        "inner_vm_profile_observed": False,
        "cleanup_or_retirement_proven": False,
        "source_custody_attested": False,
        "native_admission_inferred": False,
    }
