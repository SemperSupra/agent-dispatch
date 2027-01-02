#!/usr/bin/env python3
"""Qualify host descriptor byte counts for a fixed dos2unix Wine fixture."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import stat
import subprocess
import tempfile

REFERENCE_SHA256 = "98ce6d01bb0fc3b7c2b81830377e1f1f94b0ab6bb4f0d6669786687ac43fb92b"
INPUT = b"alpha\r\nbeta\r\n"
OUTPUT = b"alpha\nbeta\n"
TRACE_LIMIT = 4 * 1024 * 1024
TRACE_TIMEOUT = 30
RECORD = re.compile(rb"^(\d+)\s+(.*)$")
TRANSFER = re.compile(rb"^(read|write)\((\d+)(?:<([^<>]+)(?:<(char|block) \d+:\d+>)?>)?, .*, (\d+)\s*\)\s+= (-?\d+)(?:\s+([A-Z][A-Z0-9]+)\s+.*)?$")
RESUMED = re.compile(rb"^<\.\.\. (read|write) resumed>(.*)$")
TERMINAL = re.compile(rb"^\+\+\+ (?:exited with \d+|killed by [A-Z0-9]+(?: \(core dumped\))?) \+\+\+$")
TEMP_FILE = re.compile(rb"d2u[0-9a-fA-F]+\.tmp")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def parse_trace(trace, work):
    """Retain only scoped completed transfers; report loss/ambiguity separately.

    strace -f can split a syscall at a context switch. Treating an unfinished
    prefix or unmatched return as a silent zero would invalidate the negative
    control. This parser is deliberately limited to the selected read/write
    grammar and refuses to qualify a trace it cannot account for.
    """
    prefix = os.fsencode(work) + b"/"
    observations = []
    failures = []
    pending = {}
    seen, terminal = set(), set()
    failed_calls = []
    completed_calls = 0
    zero_calls = 0
    def error(number, reason):
        # Bound diagnostics independently of the already bounded raw trace.
        if len(failures) < 32:
            failures.append({"line": number, "reason": reason})
    for number, line in enumerate(trace.splitlines(), 1):
        record = RECORD.fullmatch(line)
        if not record:
            error(number, "unrecognized record prefix")
            continue
        pid, body = record.groups()
        seen.add(pid)
        if pid in terminal:
            error(number, "record follows observed task termination")
        if TERMINAL.fullmatch(body):
            terminal.add(pid)
            continue
        if body.startswith(b"--- ") and body.endswith(b" ---"):
            continue  # Signal delivery is retained in the raw trace.
        if body.endswith(b"<unfinished ...>"):
            if pid in pending or not body.startswith((b"read(", b"write(")):
                error(number, "duplicate or unknown unfinished call")
            else:
                pending[pid] = body[:-len(b"<unfinished ...>")]
            continue
        resumed = RESUMED.fullmatch(body)
        if resumed:
            first = pending.pop(pid, None)
            if first is None or not first.startswith(resumed[1] + b"("):
                error(number, "unmatched or mismatched resumed call")
                continue
            body = first + resumed[2]
        elif pid in pending:
            error(number, "new call before unfinished call returned")
        match = TRANSFER.fullmatch(body)
        if not match:
            error(number, "unrecognized read/write result")
            continue
        call, descriptor, path, device, requested, count, errno = match.groups()
        count = int(count)
        completed_calls += 1
        if count < -1 or count > int(requested):
            error(number, "return exceeds the requested transfer or has invalid negative value")
        if count < 0 and errno is None:
            error(number, "failed call has no errno")
        if count >= 0 and errno is not None:
            error(number, "nonnegative result has an errno")
        # -yy decorates character/block devices, e.g. /dev/null<char 1:3>.
        # They are complete observations but cannot be fixture regular files.
        if device is not None or path is None or not path.startswith(prefix):
            continue
        name = path[len(prefix):]
        if name == b"input.txt" or name == b"output.txt" or TEMP_FILE.fullmatch(name):
            event = {
                "host_tid": int(pid),
                "call": call.decode("ascii"),
                "file": name.decode("ascii"),
                "bytes": max(0, count),
                "return_value": count,
                "requested_bytes": int(requested),
                "errno": errno.decode("ascii") if errno else None,
            }
            if count > 0:
                observations.append(event)
            elif count == 0:
                zero_calls += 1
            else:
                failed_calls.append(event)
    if not trace or not trace.endswith(b"\n"):
        error(0, "missing trace or incomplete final record")
    if pending:
        error(0, "unfinished calls have no observed return")
    if not seen or seen != terminal:
        error(0, "traced task termination is incomplete")
    return observations, {
        "complete": not failures,
        "errors": failures,
        "completed_read_write_calls": completed_calls,
        "scoped_zero_byte_calls": zero_calls,
        "scoped_failed_calls": failed_calls,
        "seen_host_tids": sorted(int(pid) for pid in seen),
        "terminal_host_tids": sorted(int(pid) for pid in terminal),
        "pending_host_tids": sorted(int(pid) for pid in pending),
    }


def transfers(trace, work):
    """Compatibility helper; callers must inspect parse_trace health to qualify."""
    return parse_trace(trace, work)[0]


def bound_trace():
    resource.setrlimit(resource.RLIMIT_FSIZE, (TRACE_LIMIT, TRACE_LIMIT))


def fixture_bytes(path):
    """Snapshot fixed tiny files without following a replacement symlink."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 1024:
            raise ValueError("fixture snapshot is not a bounded regular file")
        data = stream.read(1025)
        if len(data) > 1024:
            raise ValueError("fixture snapshot exceeds its byte bound")
        return data


def probe(strace, wine, target, output, label, args):
    trace = output / (label + ".trace")
    diagnostic = output / (label + ".stderr")
    failures = []
    exit_code = None
    raw_trace = b""
    snapshot = None
    source_unchanged = None
    snapshot_complete = False
    with tempfile.TemporaryDirectory(prefix="cre-wine-io-", dir="/tmp") as directory:
        work = Path(directory)
        source, destination = work / "input.txt", work / "output.txt"
        source.write_bytes(INPUT)
        command = [strace, "-f", "-yy", "-s", "1", "-o", str(trace),
                   "-e", "trace=read,write", wine, str(target), *args]
        env = {key: os.environ[key] for key in (
            "PATH", "HOME", "WINEPREFIX", "WINEARCH", "WINEDLLOVERRIDES",
            "DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "LD_LIBRARY_PATH") if key in os.environ}
        env.update({"WINEDEBUG": "-all", "LC_ALL": "C.UTF-8"})
        try:
            with diagnostic.open("xb") as stderr:
                with subprocess.Popen(command, env=env, cwd=work, stdin=subprocess.DEVNULL,
                                      stdout=subprocess.DEVNULL, stderr=stderr,
                                      start_new_session=True, preexec_fn=bound_trace) as proc:
                    try:
                        exit_code = proc.wait(timeout=TRACE_TIMEOUT)
                    except subprocess.TimeoutExpired:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        exit_code = proc.wait()
                        failures.append("trace timed out; process-group termination requested")
            if trace.stat().st_size >= TRACE_LIMIT:
                failures.append("trace reached the retention limit")
            raw_trace = trace.read_bytes()[:TRACE_LIMIT]
            if diagnostic.stat().st_size >= TRACE_LIMIT:
                failures.append("diagnostic stream reached the retention limit")
        except (OSError, ValueError) as error:
            failures.append(str(error))
        try:
            source_unchanged = fixture_bytes(source) == INPUT
            snapshot = fixture_bytes(destination)
            snapshot_complete = True
        except (OSError, ValueError) as error:
            failures.append("independent snapshot: " + str(error))
        events, health = parse_trace(raw_trace, work)
        if failures:
            health["complete"] = False
        health["capture_errors"] = failures
    return {
        "exit_code": exit_code,
        "input_unchanged": source_unchanged,
        "snapshot_complete": snapshot_complete,
        "output_exists": snapshot is not None if snapshot_complete else None,
        "output_sha256": digest(snapshot) if snapshot is not None else None,
        "trace_sha256": digest(raw_trace),
        "trace_bytes": len(raw_trace),
        "trace_file": trace.name,
        "fixture_directory": str(work),
        "transfers": events,
        "capture": health,
        "diagnostic_file": diagnostic.name,
        "scope": "read/write from the traced launch and followed tasks; no Wine-server, rename or general absence claim",
    }


def version(command):
    return subprocess.check_output([command, "--version"], text=True, timeout=10).splitlines()[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--outputdir", type=Path, required=True)
    parser.add_argument("--wine", default="wine")
    parser.add_argument("--strace", default="strace")
    parser.add_argument("--prefix", type=Path, default=os.environ.get("WINEPREFIX"),
                        help="existing disposable Wine prefix (or set WINEPREFIX); never uses the default user prefix")
    args = parser.parse_args()
    target, output = args.reference.resolve(), args.outputdir.resolve()
    if digest(target.read_bytes()) != REFERENCE_SHA256:
        parser.error("reference does not match the pinned dos2unix 7.5.7 PE")
    if args.prefix is None or not args.prefix.is_absolute() or args.prefix.is_symlink() or not args.prefix.is_dir():
        parser.error("an existing absolute disposable Wine prefix is required")
    os.environ["WINEPREFIX"] = str(args.prefix.resolve())
    output.mkdir()
    convert = probe(args.strace, args.wine, target, output, "convert",
                    ["-n", "input.txt", "output.txt"])
    control = probe(args.strace, args.wine, target, output, "unknown-option", ["--cre-unknown"])
    observed = convert["transfers"]
    read_bytes = sum(event["bytes"] for event in observed
                     if (event["call"], event["file"]) == ("read", "input.txt"))
    writes = [event for event in observed
              if event["call"] == "write" and TEMP_FILE.fullmatch(event["file"].encode("ascii"))]
    write_bytes = sum(event["bytes"] for event in writes)
    versions, version_errors = {}, []
    for name, command in (("wine", args.wine), ("strace", args.strace)):
        try:
            versions[name] = version(command)
        except (OSError, subprocess.SubprocessError, IndexError) as error:
            versions[name] = None
            version_errors.append({"tool": name, "error": str(error)})
    passed = (not version_errors and convert["capture"]["complete"] and control["capture"]["complete"]
              and convert["exit_code"] == 0 and convert["input_unchanged"]
              and convert["output_sha256"] == digest(OUTPUT)
              and read_bytes == len(INPUT) and write_bytes == len(OUTPUT)
              and len({event["file"] for event in writes}) == 1
              and control["exit_code"] == 1 and control["input_unchanged"]
              and control["output_sha256"] is None and not control["transfers"])
    receipt = {
        "schema": "cre.windows-re.wine-host-io.v1",
        "qualified": passed,
        "status": "QUALIFIED" if passed else "NOT_QUALIFIED",
        "scope": "Linux host descriptor reads and writes in two disposable fixture arms",
        "reference_sha256": REFERENCE_SHA256,
        "probe_sha256": digest(Path(__file__).read_bytes()),
        "github_sha": os.environ.get("GITHUB_SHA"),
        "wine": versions["wine"],
        "strace": versions["strace"],
        "tool_errors": version_errors,
        "input_read_bytes": read_bytes if convert["capture"]["complete"] else None,
        "temporary_write_bytes": write_bytes if convert["capture"]["complete"] else None,
        "convert": convert,
        "unknown_option": control,
        "limits": {"trace_bytes_per_arm": TRACE_LIMIT, "deadline_seconds_per_arm": TRACE_TIMEOUT,
                   "fixture_snapshot_bytes": 1024},
        "limitations": ["only the two pinned fixture arms", "untraced Wine-server work excluded",
                        "no rename attribution", "no native Windows equivalence",
                        "trace resource limits and tracing may perturb target behavior"],
    }
    (output / "host-io.json").write_bytes((json.dumps(receipt, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({"qualified": passed, "input_read_bytes": receipt["input_read_bytes"],
                      "temporary_write_bytes": receipt["temporary_write_bytes"], "receipt": str(output / "host-io.json")}))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
