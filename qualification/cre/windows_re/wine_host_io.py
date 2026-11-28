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
import subprocess
import tempfile

REFERENCE_SHA256 = "98ce6d01bb0fc3b7c2b81830377e1f1f94b0ab6bb4f0d6669786687ac43fb92b"
INPUT = b"alpha\r\nbeta\r\n"
OUTPUT = b"alpha\nbeta\n"
TRACE_LIMIT = 4 * 1024 * 1024
TRACE_TIMEOUT = 30
TRANSFER = re.compile(rb"^(\d+)\s+(read|write)\(\d+<([^>]+)>, .*\)\s+= (\d+)$")
TEMP_FILE = re.compile(rb"d2u[0-9a-fA-F]+\.tmp")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def transfers(trace, work):
    prefix = os.fsencode(work) + b"/"
    observations = []
    for line in trace.splitlines():
        match = TRANSFER.fullmatch(line)
        if not match:
            continue
        pid, call, path, count = match.groups()
        if not path.startswith(prefix) or int(count) == 0:
            continue
        name = path[len(prefix):]
        if name == b"input.txt" or name == b"output.txt" or TEMP_FILE.fullmatch(name):
            observations.append({
                "host_tid": int(pid),
                "call": call.decode("ascii"),
                "file": name.decode("ascii"),
                "bytes": int(count),
            })
    return observations


def bound_trace():
    resource.setrlimit(resource.RLIMIT_FSIZE, (TRACE_LIMIT, TRACE_LIMIT))


def probe(strace, wine, target, output, label, args):
    trace = output / (label + ".trace")
    with tempfile.TemporaryDirectory(prefix="cre-wine-io-", dir="/tmp") as directory:
        work = Path(directory)
        source, destination = work / "input.txt", work / "output.txt"
        source.write_bytes(INPUT)
        command = [strace, "-f", "-yy", "-s", "1", "-o", str(trace),
                   "-e", "trace=read,write", wine, str(target), *args]
        env = {**os.environ, "WINEDEBUG": "-all", "LC_ALL": "C.UTF-8"}
        with subprocess.Popen(command, env=env, cwd=work, stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              start_new_session=True, preexec_fn=bound_trace) as proc:
            try:
                exit_code = proc.wait(timeout=TRACE_TIMEOUT)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                raise ValueError(f"{label}: trace timed out") from None
        if trace.stat().st_size >= TRACE_LIMIT:
            raise ValueError(f"{label}: trace reached the retention limit")
        raw_trace = trace.read_bytes()
        if not raw_trace or not raw_trace.endswith(b"\n"):
            raise ValueError(f"{label}: trace is missing or incomplete")
        events = transfers(raw_trace, work)
        source_unchanged = source.read_bytes() == INPUT
        snapshot = destination.read_bytes() if destination.is_file() else None
    return {
        "exit_code": exit_code,
        "input_unchanged": source_unchanged,
        "output_sha256": digest(snapshot) if snapshot is not None else None,
        "trace_sha256": digest(raw_trace),
        "trace_bytes": len(raw_trace),
        "transfers": events,
    }


def version(command):
    return subprocess.check_output([command, "--version"], text=True, timeout=10).splitlines()[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--outputdir", type=Path, required=True)
    parser.add_argument("--wine", default="wine")
    parser.add_argument("--strace", default="strace")
    args = parser.parse_args()
    target, output = args.reference.resolve(), args.outputdir.resolve()
    if digest(target.read_bytes()) != REFERENCE_SHA256:
        parser.error("reference does not match the pinned dos2unix 7.5.7 PE")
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
    passed = (convert["exit_code"] == 0 and convert["input_unchanged"]
              and convert["output_sha256"] == digest(OUTPUT)
              and read_bytes == len(INPUT) and write_bytes == len(OUTPUT)
              and len({event["file"] for event in writes}) == 1
              and control["exit_code"] == 1 and control["input_unchanged"]
              and control["output_sha256"] is None and not control["transfers"])
    receipt = {
        "schema": "cre.windows-re.wine-host-io.v1",
        "qualified": passed,
        "scope": "Linux host descriptor reads and writes in two disposable fixture arms",
        "reference_sha256": REFERENCE_SHA256,
        "wine": version(args.wine),
        "strace": version(args.strace),
        "input_read_bytes": read_bytes,
        "temporary_write_bytes": write_bytes,
        "convert": convert,
        "unknown_option": control,
    }
    (output / "host-io.json").write_bytes((json.dumps(receipt, indent=2) + "\n").encode("utf-8"))
    print(json.dumps({"qualified": passed, "input_read_bytes": read_bytes,
                      "temporary_write_bytes": write_bytes, "receipt": str(output / "host-io.json")}))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
