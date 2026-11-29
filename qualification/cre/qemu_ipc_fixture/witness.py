#!/usr/bin/env python3
"""External witness for one actual named-pipe transaction; source-known only."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "qemu_effect_fixture"))
import effect

ARMS = {"delivered": 0, "denied": 5, "missing": 4, "lost": 0}
EXPECTED = {"delivered": "MATCH", "denied": "REFUSED", "missing": "REFUSED", "lost": "UNKNOWN"}
PAYLOAD = b"AFTER!!!"

def classify(arm, rc, records, received):
    if arm not in ARMS or rc != ARMS[arm] or not isinstance(records, list):
        return "UNKNOWN"
    if received != (PAYLOAD if arm in ("delivered", "lost") else b""):
        return "UNKNOWN"
    if arm == "lost":
        return "UNKNOWN"
    # Replay only the normalized, fixed fixture vocabulary. Independent reader
    # bytes are not inferred from the trace or the writer's exit.
    if len(records) != (4 if arm == "delivered" else 2):
        return "UNKNOWN"
    parsed = [re.fullmatch(r"([1-9][0-9]{0,9}) +([ -~]{1,500})", x) if isinstance(x, str) else None for x in records]
    if not all(parsed) or len({x[1] for x in parsed}) != 1:
        return "UNKNOWN"
    events = [x[2] for x in parsed]
    if not re.fullmatch(r"exit_group\(" + str(rc) + r"\) += \?", events[-1]):
        return "UNKNOWN"
    opened = re.fullmatch(r'(?:open\("TARGET", |openat\(AT_FDCWD(?:<ROOT>)?, "TARGET", )O_WRONLY(?:\|(?:O_LARGEFILE|O_CLOEXEC))*\) += (.+)', events[0])
    if not opened:
        return "UNKNOWN"
    if arm == "delivered":
        fd = re.fullmatch(r"([0-9]{1,6})<TARGET>", opened[1])
        if not fd:
            return "UNKNOWN"
        bound = re.escape(fd[1] + "<TARGET>")
        if (re.fullmatch(r'write\(' + bound + r', "AFTER!!!", 8\) += 8', events[1])
                and re.fullmatch(r"close\(" + bound + r"\) += 0", events[2])):
            return "MATCH"
        return "UNKNOWN"
    error = {"denied": "-1 EACCES (Permission denied)", "missing": "-1 ENOENT (No such file or directory)"}[arm]
    return "REFUSED" if opened[1] == error else "UNKNOWN"

def run_arm(root, binary, qemu, tracer, arm):
    folder = root / arm
    folder.mkdir()
    path, trace = folder / "target", folder / "trace"
    fd = None
    received = b""
    rc = None
    try:
        if arm != "missing":
            os.mkfifo(path, 0o600)
            fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
            if arm == "denied":
                path.chmod(0)
        target = "/dev/null" if arm == "lost" else str(trace)
        with subprocess.Popen([tracer, "-f", "-qq", "-yy", "-e",
                    "trace=open,openat,write,close,exit_group", "-o", target,
                    qemu, "-cpu", "24KEc", str(binary), str(path)], cwd=folder,
                    env=effect.ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, start_new_session=True, preexec_fn=effect.limit_file) as child:
            try:
                rc = child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=5)
        if fd is not None:
            try:
                received = os.read(fd, 64)
            except BlockingIOError:
                received = b""
            # A second independent read must see EOF, not an undiscovered writer.
            try:
                eof = os.read(fd, 1) == b""
            except BlockingIOError:
                eof = False
        else:
            eof = None
        trace_data = b""
        if trace.exists():
            with trace.open("rb") as stream:
                trace_data = stream.read(effect.LIMIT + 1)
        records = effect.project(trace_data, path, "effect")
        status = classify(arm, rc, records, received)
        if fd is not None and eof is not True:
            status = "UNKNOWN"
        controls = {}
        if arm == "delivered" and status == "MATCH":
            wrong_pid = list(records)
            wrong_pid[1] = re.sub(r"^[0-9]+", "9999999999", wrong_pid[1])
            wrong_fd = list(records)
            wrong_fd[1] = re.sub(r"write\([0-9]+", "write(999999", wrong_fd[1])
            controls = {"wrongPid": classify(arm, rc, wrong_pid, received),
                        "wrongFd": classify(arm, rc, wrong_fd, received),
                        "missingTrace": classify(arm, rc, [], received),
                        "missingReadback": classify(arm, rc, records, b"")}
        return {"arm": arm, "exit": rc, "status": status, "records": records,
                "readerBytes": len(received), "readerSha256": hashlib.sha256(received).hexdigest(),
                "readerEof": eof, "targetAbsent": not path.exists(), "traceBytes": len(trace_data),
                "controls": controls}
    finally:
        if fd is not None:
            os.close(fd)
        if path.exists():
            path.chmod(0o600)

def main():
    if len(sys.argv) != 2:
        return 2
    out = {"schema":"cre.qemu.ipc-witness/1","result":"FAIL","sourceSha":os.getenv("GITHUB_SHA",""),
           "scope":"original disposable named-pipe fixture only","productAdmission":False,"arms":[]}
    try:
        if os.geteuid() == 0:
            raise PermissionError("nonroot required")
        compiler,qemu,tracer = (shutil.which(x,path=effect.ENV["PATH"]) for x in
                                ("mips-linux-gnu-gcc","qemu-mips-static","strace"))
        if not all((compiler,qemu,tracer)):
            raise FileNotFoundError("missing tool")
        with tempfile.TemporaryDirectory(prefix="cre-ipc-",dir="/tmp") as tmp:
            root=Path(tmp)
            binary=root/"writer"
            src=Path(effect.__file__).with_name("service.S")
            subprocess.run([compiler,"-static","-nostdlib","-no-pie","-msoft-float","-mno-abicalls","-fno-pic",
                            "-march=mips32r2","-Wl,-e,_start","-o",str(binary),str(src)],
                           check=True,timeout=30,env=effect.ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            out.update(fixtureSha256=effect.file_sha(binary),qemuSha256=effect.file_sha(Path(qemu)),
                       tracerSha256=effect.file_sha(Path(tracer)))
            out["arms"]=[run_arm(root,binary,qemu,tracer,arm) for arm in ARMS]
        rows={r["arm"]:r for r in out["arms"]}
        if (all(rows[a]["status"]==EXPECTED[a] and rows[a]["exit"]==ARMS[a] for a in ARMS)
                and rows["delivered"]["readerBytes"]==rows["lost"]["readerBytes"]==8
                and rows["delivered"]["readerSha256"]==rows["lost"]["readerSha256"]==hashlib.sha256(PAYLOAD).hexdigest()
                and rows["denied"]["readerBytes"]==rows["missing"]["readerBytes"]==0
                and rows["missing"]["targetAbsent"] is True
                and rows["lost"]["traceBytes"]==0
                and rows["delivered"]["controls"]=={k:"UNKNOWN" for k in ("wrongPid","wrongFd","missingTrace","missingReadback")}):
            out["result"]="PASS"
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        out["failureClass"]=type(exc).__name__
    Path(sys.argv[1]).write_text(json.dumps(out,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({"schema":out["schema"],"result":out["result"]}))
    return 0 if out["result"]=="PASS" else 1

if __name__=="__main__":
    raise SystemExit(main())
