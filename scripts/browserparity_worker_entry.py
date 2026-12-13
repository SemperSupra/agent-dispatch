"""Consume one fixed supervisor packet inside the held BrowserParity worker."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
from itertools import islice
import json
import os
from pathlib import Path
import re
import sys
import threading
import time

import browserparity_managed_launch as launcher


_EVIDENCE_ROOT = Path("/export")
_PROC = Path("/proc")
_CHROMIUM = os.fsencode(launcher._CHROMIUM)
_MAX_PACKET_BYTES = 8192
_MAX_PROC_ENTRIES = 512
_MAX_PROC_BYTES = 16384
_MAX_WITNESS_SECONDS = 240
_PACKET_FIELDS = {"raw_assignment", "assignment_id", "reviewed_source_sha", "expected_assignment_sha256", "worker_metadata"}
_NATIVE_FIELDS = {"GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_ARCH"}
_CONTRACT = launcher.producer.contract


def _require(condition, code):
    if not condition:
        raise _CONTRACT.Denied(code)


def _wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def _packet(stream):
    data = stream.read(_MAX_PACKET_BYTES + 1)
    code = "BROWSER_WORKER_PACKET_DENIED"
    _require(0 < len(data) <= _MAX_PACKET_BYTES, code)
    try:
        packet = json.loads(data, object_pairs_hook=_CONTRACT._strict_pairs)
        _require(isinstance(packet, dict) and set(packet) == _PACKET_FIELDS and _wire(packet) == data, code)
    except (ValueError, RecursionError) as exc:
        raise _CONTRACT.Denied(code) from exc
    raw, native = packet["raw_assignment"], packet["worker_metadata"]
    assignment_id, source, digest = (packet[key] for key in (
        "assignment_id", "reviewed_source_sha", "expected_assignment_sha256",
    ))
    _require(isinstance(raw, str) and raw.isascii() and 10 <= len(raw) <= _CONTRACT.MAX_BYTES
             and isinstance(assignment_id, str) and launcher.producer.profile.SAFE_ID.fullmatch(assignment_id)
             and isinstance(source, str) and _CONTRACT.HEX40.fullmatch(source)
             and isinstance(digest, str) and _CONTRACT.HEX64.fullmatch(digest)
             and hashlib.sha256(raw.encode("ascii")).hexdigest() == digest,
             code)
    _require(isinstance(native, dict) and set(native) == _NATIVE_FIELDS
             and all(isinstance(value, str) for value in native.values())
             and native["GITHUB_SHA"] == source and re.fullmatch(r"[1-9][0-9]{0,19}", native["GITHUB_RUN_ID"])
             and native["GITHUB_RUN_ATTEMPT"] == "1" and native["RUNNER_ARCH"] == "X64",
             code)
    return packet


def _proc_bytes(path):
    with path.open("rb") as handle:
        data = handle.read(_MAX_PROC_BYTES + 1)
    if len(data) > _MAX_PROC_BYTES:
        raise ValueError("process record exceeds witness bound")
    return data


def _processes():
    entries = list(islice(_PROC.iterdir(), _MAX_PROC_ENTRIES + 1))
    if len(entries) > _MAX_PROC_ENTRIES:
        return {}
    result = {}
    for path in entries:
        if not re.fullmatch(r"[1-9][0-9]{0,9}", path.name):
            continue
        pid = int(path.name)
        try:
            fields = dict(line.split(b":\t", 1) for line in _proc_bytes(path / "status").splitlines() if b":\t" in line)
            if fields.get(b"Pid") != path.name.encode("ascii"):
                continue
            args = _proc_bytes(path / "cmdline").split(b"\0")
            result[pid] = int(fields[b"PPid"]), args, fields
        except (OSError, KeyError, ValueError):
            # Processes can exit while the kernel snapshot is read.
            continue
    return result


def _descendant(pid, ancestor, processes):
    for _ in range(len(processes)):
        if pid not in processes:
            break
        pid = processes[pid][0]
        if pid == ancestor:
            return True
    return False


def _filters(fields):
    count = fields.get(b"Seccomp_filters", b"")
    if fields.get(b"NoNewPrivs") == b"1" and fields.get(b"Seccomp") == b"2" and re.fullmatch(rb"[1-9][0-9]{0,3}", count):
        return int(count)
    return 0


def _no_sandbox(args):
    return any(arg == b"--no-sandbox" or arg.startswith(b"--no-sandbox=") for arg in args)


def _chromium_executable(pid):
    try:
        return os.readlink(os.fsencode(_PROC / str(pid) / "exe")) == _CHROMIUM
    except OSError:
        return False


def _renderer_command(args):
    # Chromium can rewrite argv to a single space-delimited process title.
    # Only use this form when there are no other nonempty argv entries.
    words = [arg for arg in args if arg]
    if len(words) == 1:
        words = words[0].split()
    return bool(words and words[0] == _CHROMIUM and b"--type=renderer" in words and not _no_sandbox(words))


def _sandbox_witness(processes, worker_pid):
    for pid, (_, args, fields) in processes.items():
        if (not args or args[0] != _CHROMIUM or _no_sandbox(args)
                or any(arg.startswith(b"--type=") for arg in args) or not _descendant(pid, worker_pid, processes)):
            continue
        browser_filters = _filters(fields)
        if not browser_filters or not _chromium_executable(pid):
            continue
        for renderer, (_, renderer_args, renderer_fields) in processes.items():
            if (not _renderer_command(renderer_args) or not _descendant(renderer, pid, processes)
                    or not _chromium_executable(renderer)):
                continue
            renderer_filters = _filters(renderer_fields)
            if renderer_filters > browser_filters:
                return browser_filters, renderer_filters
    return None


def _observe_worker(stop, witness):
    deadline = time.monotonic() + _MAX_WITNESS_SECONDS
    while not stop.is_set() and time.monotonic() < deadline:
        try:
            observed = _sandbox_witness(_processes(), os.getpid())
        except OSError:
            return
        if observed is not None:
            witness.append(observed)
            return
        stop.wait(0.02)


def _export_fields(result, run_id):
    code = "BROWSER_WORKER_EXPORT_DENIED"
    _require(isinstance(result, dict) and result.get("classification") == "LOCAL_EVIDENCE_VERIFIED_NOT_QUALIFIED", code)
    fields = {}
    for role, slot in (("capture", "capture"), ("receipt", "receipt.json")):
        value = result.get(role)
        name = f"browser-{role}-{run_id}-1"
        path = _EVIDENCE_ROOT / "browser-success-evidence" / slot
        _require(isinstance(value, dict) and value.get("name") == name and value.get("path") == path, code)
        fields[f"{role}_name"] = name
        fields[f"{role}_path"] = str(path)
    return fields


def run(stream):
    """Return the one bounded handoff after launch, export, and local witness."""
    packet = _packet(stream)
    stop, witness = threading.Event(), []
    thread = threading.Thread(target=_observe_worker, args=(stop, witness), daemon=True)
    thread.start()
    try:
        result = launcher.launch_browser_fixture(**packet, evidence_root=_EVIDENCE_ROOT)
    finally:
        stop.set()
        thread.join(timeout=2)
    _require(not thread.is_alive() and len(witness) == 1, "BROWSER_WORKER_WITNESS_DENIED")
    browser_filters, renderer_filters = witness[0]
    return {**_export_fields(result, packet["worker_metadata"]["GITHUB_RUN_ID"]),
            "browser_filters": browser_filters, "renderer_filters": renderer_filters}


def main():
    if not sys.flags.isolated or not sys.dont_write_bytecode:
        return 4
    try:
        with open(os.devnull, "w", encoding="utf-8") as quiet, redirect_stdout(quiet), redirect_stderr(quiet):
            response = _wire(run(sys.stdin.buffer)).decode("ascii")
    except Exception:
        # No packet fields or subordinate error output cross the worker boundary.
        return 4
    sys.stdout.write(response)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
