#!/usr/bin/env python3
"""Fixed source-known QEMU read experiment; never accept arbitrary commands.
Host strace is the observation vantage; the parent reads fixture bytes independently.
No firmware, router, guest network, or native CRE session is involved.
"""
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
from capture import capture

LIMIT = 1024 * 1024
PAYLOAD = b"CRE-QEMU"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C"}

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def classify(trace, path, arm):
    # The target is an original fixed fixture, not arbitrary trace data.
    # Require both successful file-open and fd-bound read, or the expected errno.
    if not trace or len(trace) >= LIMIT:
        return "UNKNOWN"
    name = re.escape(str(path))
    lines = trace.decode("ascii", errors="replace").splitlines()
    opens = [line for line in lines if re.search(r'\bopen(?:at)?\(.*"' + name + r'", O_RDONLY(?:\|[A-Z_]+)*\)', line)]
    if arm == "read":
        good = any(re.search(r' = \d+<' + name + r'>$', line) for line in opens)
        read = any(re.search(r'\bread\(\d+<' + name + r'>, .*?, 8\) = 8$', line) for line in lines)
        return "OBSERVED" if good and read else "UNKNOWN"
    errno = {"denied": "EACCES", "missing": "ENOENT"}[arm]
    return "OBSERVED" if any(re.search(r' = -1 ' + errno + r'\b', line) for line in opens) else "UNKNOWN"

def limit_file():
    resource.setrlimit(resource.RLIMIT_FSIZE, (LIMIT, LIMIT))

def run_arm(root, qemu, tracer, binary, arm, projections=None):
    path = root / arm
    trace_path = root / (arm + ".trace")
    if arm != "missing":
        path.write_bytes(PAYLOAD)
    before = path.read_bytes() if path.exists() else None
    if arm == "denied":
        path.chmod(0)
    try:
        with subprocess.Popen(
            [tracer, "-f", "-qq", "-yy", "-e", "trace=open,openat,read,close,exit_group",
             "-o", str(trace_path), qemu, "-cpu", "24KEc", str(binary), str(path)],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env=ENV, cwd=root, start_new_session=True, preexec_fn=limit_file,
        ) as child:
            try:
                rc = child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait()
                return {"arm": arm, "result": "UNKNOWN", "reason": "TIMEOUT"}
    finally:
        if arm == "denied":
            path.chmod(0o600)
    after = path.read_bytes() if path.exists() else None
    with trace_path.open("rb") as stream:
        trace = stream.read(LIMIT + 1)
    observation = classify(trace, path, arm)
    # Independent file state check, not guest-reported state.
    effect = before == after and before == (None if arm == "missing" else PAYLOAD)
    if projections is not None:
        projections.append(capture(trace, path, arm, rc, effect))
    expected = {"read": 0, "missing": 4, "denied": 5}[arm]
    return {
        "arm": arm, "guestExit": rc, "traceObservation": observation,
        "hostObservedSignal": signal.Signals(-rc).name if rc < 0 and -rc in signal.Signals._value2member_map_ else None,
        "fixtureUnchanged": effect, "traceBytes": len(trace),
        "withheldTraceObservation": classify(b"", path, arm),
        "result": "PASS" if rc == expected and observation == "OBSERVED" and effect else "FAIL",
    }


def run_deadline(root, qemu, tracer, binary):
    # A fixed FIFO with no writer makes the source-known read fixture wait.
    # A deadline is a host observation, not proof of the exact blocked syscall.
    fifo = root / "stall"
    os.mkfifo(fifo, 0o600)
    before = fifo.stat()
    with subprocess.Popen(
        [tracer, "-f", "-qq", "-yy", "-e", "trace=open,openat,read,close,exit_group",
         "-o", str(root / "stall.trace"), qemu, "-cpu", "24KEc", str(binary), str(fifo)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env=ENV, cwd=root, start_new_session=True, preexec_fn=limit_file,
    ) as child:
        try:
            child.wait(timeout=2)
            return {"result": "FAIL", "reason": "PREMATURE_EXIT"}
        except subprocess.TimeoutExpired:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            rc = child.wait(timeout=5)
    after = fifo.stat()
    return {"result": "UNKNOWN", "reason": "DEADLINE_EXPIRED",
            "terminationObserved": rc != 0,
            "fixtureUnchanged": (before.st_dev, before.st_ino, before.st_mode) ==
                                (after.st_dev, after.st_ino, after.st_mode)}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", required=True, type=Path)
    parser.add_argument("--evidence", type=Path, help="retain only allowlisted fixture trace records")
    args = parser.parse_args()
    source = os.environ.get("GITHUB_SHA", "")
    evidence = {"schema": "cre.qemu.source-known-trace/1", "sourceSha": source if re.fullmatch(r"[a-f0-9]{40}", source) else None, "arms": []}
    out = {"schema": "cre.qemu.source-known-read/1", "result": "FAIL",
           "scope": "source-known MIPS fixture; host syscall observer",
           "stockServiceExecution": "NOT_ESTABLISHED",
           "nativeCRELiveSession": "NOT_CONNECTED",
           "physicalValidation": "NOT_RUN", "routerMutationAuthority": "NONE",
           "arms": []}
    try:
        if os.geteuid() == 0:
            raise PermissionError("nonroot required for EACCES oracle")
        compiler, qemu, tracer = (shutil.which(x, path=ENV["PATH"]) for x in
                                 ("mips-linux-gnu-gcc", "qemu-mips-static", "strace"))
        if not all((compiler, qemu, tracer)):
            raise FileNotFoundError("missing fixed tool")
        with tempfile.TemporaryDirectory(prefix="cre-qemu-", dir="/tmp") as tmp:
            root = Path(tmp)
            binary = root / "service"
            subprocess.run([compiler, "-static", "-nostdlib", "-no-pie",
                            "-msoft-float", "-mno-abicalls", "-fno-pic",
                            "-march=mips32r2", "-Wl,-e,_start", "-o", str(binary),
                            str(Path(__file__).with_name("service.S"))],
                           check=True, timeout=30, env=ENV,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            out["fixtureSha256"] = digest(binary)
            out["qemuSha256"] = digest(Path(qemu))
            out["tracerSha256"] = digest(Path(tracer))
            for key in ("fixtureSha256", "qemuSha256", "tracerSha256"):
                evidence[key] = out[key]
            for arm in ("read", "missing", "denied"):
                out["arms"].append(run_arm(root, qemu, tracer, binary, arm, evidence["arms"] if args.evidence else None))
            if args.evidence:
                evidence["deadline"] = run_deadline(root, qemu, tracer, binary)
            out["result"] = "PASS" if all(x["result"] == "PASS" and
                x.get("withheldTraceObservation") == "UNKNOWN" for x in out["arms"]) else "FAIL"
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        out["failureClass"] = type(exc).__name__
    if args.evidence:
        args.evidence.write_text(json.dumps(evidence, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    args.receipt.write_text(json.dumps(out, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"schema": out["schema"], "result": out["result"]}))
    return 0 if out["result"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
