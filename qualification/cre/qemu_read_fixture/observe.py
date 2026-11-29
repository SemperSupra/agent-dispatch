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

def run_arm(root, qemu, tracer, binary, arm):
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
            env=ENV, start_new_session=True, preexec_fn=limit_file,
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
    expected = {"read": 0, "missing": 4, "denied": 5}[arm]
    return {
        "arm": arm, "guestExit": rc, "traceObservation": observation,
        "hostObservedSignal": signal.Signals(-rc).name if rc < 0 and -rc in signal.Signals._value2member_map_ else None,
        "fixtureUnchanged": effect, "traceBytes": len(trace),
        "withheldTraceObservation": classify(b"", path, arm),
        "result": "PASS" if rc == expected and observation == "OBSERVED" and effect else "FAIL",
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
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
        with tempfile.TemporaryDirectory(prefix="cre-qemu-") as tmp:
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
            for arm in ("read", "missing", "denied"):
                out["arms"].append(run_arm(root, qemu, tracer, binary, arm))
            out["result"] = "PASS" if all(x["result"] == "PASS" and
                x.get("withheldTraceObservation") == "UNKNOWN" for x in out["arms"]) else "FAIL"
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        out["failureClass"] = type(exc).__name__
    args.receipt.write_text(json.dumps(out, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"schema": out["schema"], "result": out["result"]}))
    return 0 if out["result"] == "PASS" else 1

if __name__ == "__main__":
    raise SystemExit(main())
