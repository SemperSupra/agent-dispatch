"""Prepare held BrowserParity upload outputs after verified worker retirement.

The supervisor must own the export root and establish worker exit, destruction
and absence before calling this module. This code checks the local handoff and
does not grant authority, upload evidence or perform the independent oracle.
"""

from __future__ import annotations

from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import re
import stat
import sys

import browserparity_artifact_export as export
import gha_assignment_execute as producer
import verify_browserparity_archive as archive
import verify_browserparity_stream as stream
import verify_gha_assignment_receipt as receipt_v2
import verify_gha_typed_receipt as receipt


_SUCCESS = "browser-success-evidence"
_CAPTURE = "capture"
_RECEIPT = "receipt.json"
MANAGED_RECEIPT = "managed-receipt"
_OUTPUTS = ("capture_name", "capture_path", "receipt_name", "receipt_path")
_SAFE_PATH = re.compile(r"/(?:[A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+")
_CAPTURE_NAME = re.compile(r"browser-capture-([1-9][0-9]{0,19})-1")
_NATIVE_OUTPUT_DIR = "_runner_file_commands"
_NATIVE_OUTPUT_NAME = re.compile(r"set_output_[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_SNAPSHOTS = {"dom": "html", "ax": "txt", "pixels": "png"}


def _canonical(path):
    stream.require(isinstance(path, Path) and _SAFE_PATH.fullmatch(str(path))
                   and path.resolve(strict=True) == path, "RELEASE_NONCANONICAL_PATH")


def _role_values(root, run_id, *, managed_receipt=False):
    success = root / _SUCCESS
    return {
        "capture_name": f"browser-capture-{run_id}-1",
        "capture_path": str(success / _CAPTURE),
        "receipt_name": f"browser-receipt-{run_id}-1",
        "receipt_path": str(success / (MANAGED_RECEIPT if managed_receipt else _RECEIPT)),
    }


def _receipt_scope(data, run_id, stream_digest):
    doc = stream.parse(data)
    stream.require(type(doc) is dict and set(doc) == receipt_v2.FIELDS
                   and doc["schema"] == producer.RECEIPT_V2
                   and doc["profile_id"] == "browserparity-chromium-fixture-v1"
                   and doc["workload"] == "browserparity-chromium-fixture"
                   and doc["data_class"] == "public-synthetic"
                   and doc["qualified"] is True and doc["shape_verified"] is True
                   and doc["run_id"] == run_id and doc["run_attempt"] == "1"
                   and stream.ident(doc["source_sha"], receipt.HEX40)
                   and stream.ident(doc["assignment_sha256"], receipt.HEX64), "RELEASE_RECEIPT_IDENTITY")
    scope = hashlib.sha256("\0".join(("browserparity-run-scope/v1", doc["source_sha"],
                                     doc["assignment_sha256"], run_id, "1")).encode("ascii")).hexdigest()[:32]
    result = doc["result"]
    stream.require(type(result) is dict and result.get("classification") == "PASS"
                   and result.get("oracle_verified") is True
                   and result.get("run_scope") == scope
                   and result.get("stream_sha256") == stream_digest, "RELEASE_RECEIPT_CAPTURE_MISMATCH")
    return scope


def _snapshot_pins(data, scope):
    lines = data.splitlines()
    stream.require(data.endswith(b"\n") and len(lines) == 21
                   and lines[0] == ("BROWSER_VERSION=" + stream.VERSION).encode(), "RELEASE_STREAM_SHAPE")
    pins = {}
    # Recover the worker's existing per-file commitments without rejudging its
    # trial plans, events, effects or differential controls.
    for block in range(4):
        for line in lines[2 + block * 5:6 + block * 5]:
            row = stream.parse(line)
            observation = row.get("observation") if type(row) is dict else None
            occurrence = observation.get("scope") if type(observation) is dict else None
            stream.require(type(occurrence) is dict and occurrence.get("run") == scope
                           and stream.ident(occurrence.get("trial"), stream.HEX32), "RELEASE_STREAM_SCOPE")
            for stage in ("before", "after"):
                snapshot = observation.get(stage)
                stream.require(type(snapshot) is dict, "RELEASE_SNAPSHOT_SHAPE")
                for kind, extension in _SNAPSHOTS.items():
                    name = f"{scope}-{occurrence['trial']}-{stage}-{kind}.{extension}"
                    digest = snapshot.get(kind)
                    stream.require(name not in pins and stream.ident(digest, stream.HEX64), "RELEASE_SNAPSHOT_PIN")
                    pins[name] = digest
    return pins


def release_outputs(export_root: Path, worker_result: dict, expected_run_id: str) -> dict[str, str]:
    """Map the retired worker's two exact export roles to checked host paths."""
    stream.require(stream.ident(expected_run_id, receipt.RUN_ID), "RELEASE_RUN_ID")
    stream.require(type(worker_result) is dict and set(worker_result) == set(_OUTPUTS) | {
        "browser_filters", "renderer_filters",
    }, "RELEASE_WORKER_FIELDS")
    expected = _role_values(Path("/export"), expected_run_id)
    stream.require(all(type(worker_result[key]) is str and worker_result[key] == expected[key] for key in _OUTPUTS),
                   "RELEASE_WORKER_ROLES")
    browser_filters, renderer_filters = worker_result["browser_filters"], worker_result["renderer_filters"]
    stream.require(type(browser_filters) is int and type(renderer_filters) is int
                   and 0 < browser_filters < renderer_filters, "RELEASE_WORKER_FILTERS")

    owner = os.getuid()
    try:
        _canonical(export_root)
        export._directory(export_root, owner)
        success = export_root / _SUCCESS
        capture = success / _CAPTURE
        raw = capture / "raw"
        for directory in (success, capture, raw):
            export._directory(directory, owner)
        stream.require(export._names(export_root, 1) == {_SUCCESS}
                       and export._names(success, 2) == {_CAPTURE, _RECEIPT}
                       and export._names(capture, 3) == {"stream.jsonl", "stderr.txt", "raw"},
                       "RELEASE_EXPORT_INVENTORY")
        data = export._read_capture_member(capture / "stream.jsonl", owner, stream.MAX_STREAM)
        stderr = export._read_capture_member(capture / "stderr.txt", owner, archive.MAX_STDERR)
        stream.require(not stderr, "RELEASE_STDERR_NONEMPTY")
        receipt_bytes = export._read_capture_member(success / _RECEIPT, owner, receipt.MAX_RECEIPT)
        scope = _receipt_scope(receipt_bytes, expected_run_id, stream.digest(data))
        pins = _snapshot_pins(data, scope)
        stream.require(export._names(raw, 96) == pins.keys(), "RELEASE_RAW_INVENTORY")
        total = len(data)
        for name, digest in pins.items():
            snapshot = export._read_capture_member(raw / name, owner, stream.MAX_RAW)
            total += len(snapshot)
            stream.require(total <= archive.MAX_TOTAL, "RELEASE_CAPTURE_SIZE")
            stream.require(snapshot and stream.digest(snapshot) == digest, "RELEASE_RAW_DIGEST")
    except (OSError, RuntimeError) as exc:
        raise stream.Denied("RELEASE_EXPORT_UNAVAILABLE") from exc
    return _role_values(export_root, expected_run_id)


def _step_output_payload(outputs, *, managed_receipt=False):
    stream.require(type(outputs) is dict and set(outputs) == set(_OUTPUTS)
                   and all(type(value) is str for value in outputs.values()), "RELEASE_OUTPUT_FIELDS")
    name = _CAPTURE_NAME.fullmatch(outputs["capture_name"])
    stream.require(name is not None, "RELEASE_OUTPUT_ROLES")
    root = Path(outputs["capture_path"]).parent.parent
    stream.require(outputs == _role_values(root, name[1], managed_receipt=managed_receipt), "RELEASE_OUTPUT_ROLES")
    _canonical(root)
    _canonical(Path(outputs["capture_path"]))
    _canonical(Path(outputs["receipt_path"]))
    export._directory(root, os.getuid())
    if managed_receipt:
        bundle = Path(outputs["receipt_path"])
        export._directory(bundle, os.getuid())
        stream.require(export._names(bundle, 2) == {_RECEIPT, "runtime-witness.json"},
                       "RELEASE_MANAGED_RECEIPT_INVENTORY")
        for member_name, limit in ((_RECEIPT, receipt.MAX_RECEIPT), ("runtime-witness.json", 4096)):
            stream.require(export._read_capture_member(bundle / member_name, os.getuid(), limit),
                           "RELEASE_MANAGED_RECEIPT_INVENTORY")
    payload = "".join(f"{key}={outputs[key]}\n" for key in _OUTPUTS).encode("ascii")
    return root, name[1], payload


def write_step_outputs(outputs: dict[str, str], output_file: Path) -> None:
    """Atomically install the four role values in a new private staging file."""
    try:
        root, _, payload = _step_output_payload(outputs)
        stream.require(isinstance(output_file, Path) and _SAFE_PATH.fullmatch(str(output_file))
                       and output_file != root and not output_file.is_relative_to(root),
                       "RELEASE_OUTPUT_PATH")
        _canonical(output_file.parent)
        export._directory(output_file.parent, os.getuid())
        export._write_receipt(output_file, payload)
    except (OSError, RuntimeError) as exc:
        raise stream.Denied("RELEASE_OUTPUT_UNAVAILABLE") from exc


def _owned_entry(info, owner, kind):
    return stat.S_IFMT(info.st_mode) == kind and info.st_uid == owner and not info.st_mode & 0o022


def append_native_step_outputs(outputs, output_file: Path, runner_temp: Path, *, managed_receipt=False) -> None:
    """Append exactly once to the current Linux runner's empty command file.

    Call only after verified retirement, with native runner paths and exclusive
    host custody. An I/O failure can leave a prefix and must fail the step.
    """
    code = "RELEASE_NATIVE_OUTPUT_UNAVAILABLE"
    owner = os.getuid() if sys.platform == "linux" else 0
    stream.require(owner > 0, "RELEASE_NATIVE_OUTPUT_PLATFORM")
    import fcntl

    try:
        root, run_id, payload = _step_output_payload(outputs, managed_receipt=managed_receipt)
        _canonical(runner_temp)
        stream.require(root == runner_temp / f"browserparity-managed-{run_id}-1"
                       and isinstance(output_file, Path) and output_file.parent == runner_temp / _NATIVE_OUTPUT_DIR
                       and _NATIVE_OUTPUT_NAME.fullmatch(output_file.name) and len(payload) <= 8192,
                       "RELEASE_NATIVE_OUTPUT_PATH")
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        with ExitStack() as stack:
            temp_fd = os.open(runner_temp, directory_flags)
            stack.callback(os.close, temp_fd)
            commands_fd = os.open(_NATIVE_OUTPUT_DIR, directory_flags, dir_fd=temp_fd)
            stack.callback(os.close, commands_fd)
            before = os.stat(output_file.name, dir_fd=commands_fd, follow_symlinks=False)
            stream.require(_owned_entry(before, owner, stat.S_IFREG) and before.st_nlink == 1, code)
            fd = os.open(output_file.name, os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=commands_fd)
            stack.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

            def check_identity(size):
                _canonical(runner_temp)
                temp, commands, opened = (os.fstat(handle) for handle in (temp_fd, commands_fd, fd))
                stream.require(_owned_entry(temp, owner, stat.S_IFDIR)
                               and _owned_entry(commands, owner, stat.S_IFDIR)
                               and _owned_entry(opened, owner, stat.S_IFREG)
                               and os.path.samestat(temp, runner_temp.lstat())
                               and os.path.samestat(commands, os.stat(_NATIVE_OUTPUT_DIR, dir_fd=temp_fd,
                                                                      follow_symlinks=False))
                               and os.path.samestat(opened, before)
                               and os.path.samestat(opened, os.stat(output_file.name, dir_fd=commands_fd,
                                                                    follow_symlinks=False))
                               and opened.st_nlink == 1 and opened.st_size == size, code)

            check_identity(0)
            stream.require(os.write(fd, payload) == len(payload), code)
            stream.require(os.pread(fd, len(payload) + 1, 0) == payload, code)
            check_identity(len(payload))
    except (OSError, RuntimeError) as exc:
        raise stream.Denied(code) from exc
