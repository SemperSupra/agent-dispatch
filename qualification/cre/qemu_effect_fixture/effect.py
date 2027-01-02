#!/usr/bin/env python3
"""Host-observed source-known QEMU effect experiment, not device qualification."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import subprocess
import tempfile

LIMIT = 1024 * 1024
BEFORE = b"BEFORE!!"
AFTER = b"AFTER!!!"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"}
ARMS = {"effect": 0, "denied": 5, "missing": 4, "discarded": 0}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def project(trace, path, arm):
    """Only retain fixed synthetic syscall records; unknown text is never emitted."""
    if not trace or len(trace) >= LIMIT:
        return []
    try:
        lines = trace.decode("ascii").splitlines()
    except UnicodeError:
        return []
    p = re.escape(str(path))
    root = re.escape(str(path.parent))
    pid = r"([1-9][0-9]{0,9}) +"
    fd = r"[0-9]{1,6}"
    target = re.compile(pid + r'(?:open(?:at)?\((?:AT_FDCWD(?:<' + root + r'>)?, )?"' + p +
        r'", O_WRONLY(?:\|(?:O_LARGEFILE|O_CLOEXEC))*\) += (?:' + fd + '<' + p +
        r'>|-1 (?:ENOENT \(No such file or directory\)|EACCES \(Permission denied\)))'
        r'|write\(' + fd + '<' + p + r'>, "AFTER!!!", 8\) += 8'
        r'|close\(' + fd + '<' + p + r'>\) += 0)\Z')
    terminal = re.compile(pid + r"exit_group\([0-9]{1,3}\) += \?\Z")
    chosen = [line for line in lines if str(path) in line]
    if not chosen or any(not target.fullmatch(line) for line in chosen):
        return []
    pids = {target.fullmatch(line)[1] for line in chosen}
    if len(pids) != 1:
        return []
    # Normalize only the exact fixture path and its parent, not arbitrary text.
    selected = [line.replace(str(path), "TARGET").replace(str(path.parent), "ROOT")
                for line in lines if target.fullmatch(line) or
                (terminal.fullmatch(line) and terminal.fullmatch(line)[1] in pids)]
    return selected if 0 < len(selected) <= 4 else []


def classify(records, arm, rc, before, after):
    if arm not in ARMS or type(rc) is not int or rc != ARMS[arm]:
        return "UNKNOWN"
    wanted = (BEFORE, AFTER) if arm in ("effect", "discarded") else (
        (BEFORE, BEFORE) if arm == "denied" else (None, None))
    if (before, after) != wanted or not isinstance(records, list):
        return "UNKNOWN"
    if len(records) != (4 if arm == "effect" else 2):
        return "UNKNOWN"
    events = []
    pids = set()
    for line in records:
        if not isinstance(line, str) or len(line) > 512:
            return "UNKNOWN"
        match = re.fullmatch(r"([1-9][0-9]{0,9}) +([ -~]+)", line)
        if not match:
            return "UNKNOWN"
        pids.add(match[1])
        events.append(match[2])
    if len(pids) != 1 or not re.fullmatch(r"exit_group\(" + str(rc) + r"\) += \?", events[-1]):
        return "UNKNOWN"
    opened = re.fullmatch(r'(?:open\("TARGET", |openat\(AT_FDCWD(?:<ROOT>)?, "TARGET", )'
                          r'O_WRONLY(?:\|(?:O_LARGEFILE|O_CLOEXEC))*\) += (.+)', events[0])
    if not opened:
        return "UNKNOWN"
    if arm == "effect":
        fd = re.fullmatch(r"([0-9]{1,6})<TARGET>", opened[1])
        if not fd:
            return "UNKNOWN"
        binding = fd[1] + "<TARGET>"
        if not re.fullmatch(r'write\(' + binding + r', "AFTER!!!", 8\) += 8', events[1]):
            return "UNKNOWN"
        if not re.fullmatch(r"close\(" + binding + r"\) += 0", events[2]):
            return "UNKNOWN"
        return "MATCH"
    expected = {"denied": "-1 EACCES (Permission denied)",
                "missing": "-1 ENOENT (No such file or directory)"}.get(arm)
    return "REFUSED" if expected and opened[1] == expected else "UNKNOWN"


def limit_file():
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT, LIMIT))


def run_arm(root, qemu, tracer, binary, arm):
    folder = root / arm
    folder.mkdir()
    path = folder / "target"
    trace_path = folder / "trace"
    if arm != "missing":
        path.write_bytes(BEFORE)
    before = path.read_bytes() if path.exists() else None
    if arm == "denied":
        path.chmod(0)
    try:
        # Discarded arm: real execution with observer output intentionally sent
        # to /dev/null. This is controlled evidence loss, not natural failure.
        target = "/dev/null" if arm == "discarded" else str(trace_path)
        with subprocess.Popen([tracer, "-f", "-qq", "-yy", "-e",
                "trace=open,openat,write,close,exit_group", "-o", target,
                qemu, "-cpu", "24KEc", str(binary), str(path)],
                cwd=folder, env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, start_new_session=True, preexec_fn=limit_file) as child:
            try:
                rc = child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)
                return {"arm": arm, "status": "UNKNOWN", "reason": "DEADLINE_EXPIRED"}
    finally:
        if arm == "denied":
            path.chmod(0o600)
    after = path.read_bytes() if path.exists() else None
    trace = b""
    if trace_path.exists():
        with trace_path.open("rb") as f:
            trace = f.read(LIMIT + 1)
    records = project(trace, path, arm)
    return {"arm": arm, "status": classify(records, arm, rc, before, after),
            "exit": rc, "records": records, "traceBytes": len(trace),
            "beforeSha256": sha(before) if before is not None else None,
            "afterSha256": sha(after) if after is not None else None,
            "beforeBytes": len(before) if before is not None else None,
            "afterBytes": len(after) if after is not None else None,
            "captureMode": "DISCARDED_AT_SOURCE" if arm == "discarded" else "HOST_STRACE",
            "effectReadback": (before, after) == ((BEFORE, AFTER) if arm in ("effect", "discarded")
                                else ((BEFORE, BEFORE) if arm == "denied" else (None, None)))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    out = {"schema": "cre.qemu.source-known-effect/1", "result": "FAIL", "arms": [],
           "sourceSha": os.getenv("GITHUB_SHA", ""),
           "scope": "original disposable MIPS fixture only",
           "nativeCRELiveSession": "NOT_CONNECTED", "physicalValidation": "NOT_RUN",
           "productAdmission": False, "routerMutationAuthority": "NONE"}
    try:
        if os.geteuid() == 0:
            raise PermissionError("nonroot required")
        compiler, qemu, tracer = (shutil.which(x, path=ENV["PATH"]) for x in
                                  ("mips-linux-gnu-gcc", "qemu-mips-static", "strace"))
        if not all((compiler, qemu, tracer)):
            raise FileNotFoundError("missing tool")
        with tempfile.TemporaryDirectory(prefix="cre-effect-", dir="/tmp") as tmp:
            root = Path(tmp)
            binary = root / "service"
            subprocess.run([compiler, "-static", "-nostdlib", "-no-pie", "-msoft-float",
                            "-mno-abicalls", "-fno-pic", "-march=mips32r2", "-Wl,-e,_start",
                            "-o", str(binary), str(Path(__file__).with_name("service.S"))],
                           check=True, timeout=30, env=ENV, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            out.update(fixtureSha256=file_sha(binary), qemuSha256=file_sha(Path(qemu)),
                       tracerSha256=file_sha(Path(tracer)))
            out["arms"] = [run_arm(root, qemu, tracer, binary, arm) for arm in ARMS]
        expected = ["MATCH", "REFUSED", "REFUSED", "UNKNOWN"]
        if ([x["status"] for x in out["arms"]] == expected and
                all(x.get("effectReadback") is True for x in out["arms"]) and
                out["arms"][-1].get("traceBytes") == 0):
            out["result"] = "PASS"
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        out["failureClass"] = type(exc).__name__
    args.receipt.write_text(json.dumps(out, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"schema": out["schema"], "result": out["result"]}))
    return 0 if out["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
