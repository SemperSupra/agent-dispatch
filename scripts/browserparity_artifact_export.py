"""Held artifact handoff for a quiesced BrowserParity candidate.

The approved worker supervisor must own the temporary root, dependencies and
process isolation, and call this after the held producer has retired. This
module does not launch a browser, upload artifacts or grant execution.
"""

from __future__ import annotations

import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import stat
import tempfile
import zipfile

import gha_assignment_execute as producer
import verify_browserparity_archive as archive
import verify_browserparity_stream as stream
import verify_gha_assignment_receipt as verifier
import verify_gha_typed_receipt as receipt


def _names(path, limit):
    return {entry.name for entry in itertools.islice(path.iterdir(), limit + 1)}


def _directory(path, owner):
    info = path.lstat()
    stream.require(stat.S_ISDIR(info.st_mode) and info.st_uid == owner and
                   stat.S_IMODE(info.st_mode) == 0o700, "UNSAFE_EXPORT_DIRECTORY")


def _read_capture_member(path, owner, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        before = os.fstat(handle.fileno())
        stream.require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                       before.st_uid == owner and 0 <= before.st_size <= limit,
                       "UNSAFE_EXPORT_MEMBER")
        data = handle.read(limit + 1)
        after = os.fstat(handle.fileno())
        stream.require(len(data) == before.st_size == after.st_size and
                       before.st_mtime_ns == after.st_mtime_ns and
                       before.st_ctime_ns == after.st_ctime_ns,
                       "EXPORT_MEMBER_CHANGED")
    return data


def _capture_archive(capture, owner):
    raw = capture / "raw"
    _directory(capture, owner)
    _directory(raw, owner)
    stream.require(_names(capture, 3) == {"stream.jsonl", "stderr.txt", "raw"},
                   "EXPORT_CAPTURE_INVENTORY")
    raw_names = _names(raw, 96)
    stream.require(len(raw_names) == 96 and all(archive.RAW.fullmatch("raw/" + name)
                                                for name in raw_names),
                   "EXPORT_RAW_INVENTORY")
    names = {"stream.jsonl": stream.MAX_STREAM, "stderr.txt": archive.MAX_STDERR,
             **{"raw/" + name: stream.MAX_RAW for name in sorted(raw_names)}}
    output = io.BytesIO()
    total = 0
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as zipped:
        for name, limit in names.items():
            data = _read_capture_member(capture / name, owner, limit)
            total += len(data)
            stream.require(total <= archive.MAX_TOTAL, "EXPORT_CAPTURE_SIZE")
            zipped.writestr(name, data)
    return output.getvalue()


def _write_receipt(path, data):
    # Install only a complete file, and do not replace a prior receipt.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".receipt-", delete=False) as staged:
        temp = Path(staged.name)
        try:
            staged.write(data)
            staged.flush()
            os.fsync(staged.fileno())
            os.link(temp, path, follow_symlinks=False)
        finally:
            temp.unlink(missing_ok=True)


def prepare_artifact_export(raw_assignment, reviewed_source_sha, expected_assignment_sha256, *,
                            evidence_root, candidate, worker_metadata, local_started_at):
    """Return a disjoint receipt and capture path after local verification.

    ``candidate`` is the result of the held ``browser_capture_candidate`` call.
    The start time is the isolated worker's local observation. The independent
    receiver must still bind the provider's native timestamp and artifact pins.
    """
    clock = producer.contract._timestamp(local_started_at)
    plan = producer.contract.admit(raw_assignment, trusted_source_sha=reviewed_source_sha, now=clock)
    stream.require(plan["assignment_sha256"] == expected_assignment_sha256, "ASSIGNMENT_DIGEST_DRIFT")
    stream.require(isinstance(evidence_root, Path), "BROWSER_EVIDENCE_ROOT_DENIED")
    launch = producer.browser_launch_plan(plan, worker_metadata, evidence_root=evidence_root)
    stream.require(isinstance(candidate, dict) and
                   candidate.get("classification") == "LOCAL_EVIDENCE_VERIFIED_NOT_QUALIFIED" and
                   isinstance(candidate.get("receipt"), dict), "EXPORT_CAPTURE_NOT_READY")
    success = launch["evidence"].with_name("browser-success-evidence")
    capture = success / "capture"
    stream.require(candidate.get("success_evidence") == str(capture), "EXPORT_CAPTURE_PATH_MISMATCH")
    receipt_path = success / "receipt.json"
    try:
        owner = os.getuid()
        _directory(success, owner)
        stream.require(_names(evidence_root, 1) == {success.name} and
                       _names(success, 1) == {capture.name}, "EXPORT_ROOT_INVENTORY")
        capture_bytes = _capture_archive(capture, owner)
        archive_sha = hashlib.sha256(capture_bytes).hexdigest()
        stream_sha = archive.pin_stream_from_bound_archive(capture_bytes, trusted_archive_sha256=archive_sha)
        receipt_bytes = (json.dumps(candidate["receipt"], sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
        run_id = worker_metadata["GITHUB_RUN_ID"]
        verdict = verifier.evaluate(
            assignment_json=raw_assignment, receipt_bytes=receipt_bytes, trusted_source_sha=reviewed_source_sha,
            trusted_run_id=run_id, trusted_runner=plan["runner"],
            trusted_receipt_sha256=hashlib.sha256(receipt_bytes).hexdigest(),
            trusted_native_created_at=local_started_at, trusted_run_attempt="1",
            browser_archive_bytes=capture_bytes, trusted_browser_archive_sha256=archive_sha,
            trusted_browser_stream_sha256=stream_sha,
        )
        stream.require(verdict["classification"] == "PASS" and verdict["browser_run_scope"] == launch["scope"],
                       "EXPORT_VERDICT_MISMATCH")
        _write_receipt(receipt_path, receipt_bytes)
    except (OSError, receipt.VerdictError) as exc:
        raise stream.Denied("EXPORT_EVIDENCE_NOT_VERIFIED") from exc
    return {
        "classification": "LOCAL_EVIDENCE_VERIFIED_NOT_QUALIFIED",
        "capture": {"name": f"browser-capture-{run_id}-1", "path": capture},
        "receipt": {"name": f"browser-receipt-{run_id}-1", "path": receipt_path},
    }
