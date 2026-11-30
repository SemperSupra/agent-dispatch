#!/usr/bin/env python3
"""Exercise a genuine, isolated QEMU ARM QMP control channel (not CRE native integration).

The fixture boots no firmware: it qualifies observe/pause/resume/stop boundaries.
Every host action has an explicit status receipt. Never expose QMP remotely.
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

ROOT = Path(os.environ.get("CRE_QMP_OUTPUT", "/tmp/cre-qmp-r08"))
ROOT.mkdir(parents=True, exist_ok=True)
SOCKET = ROOT / "qmp.sock"
report = {
    "schema": "cre-qmp-observatory-r08-v1",
    "claim_ceiling": "ACTUAL_QEMU_CONTROL_PLANE_ONLY",
    "target_hardware_emulated": False,
    "radio_firmware_executed": False,
    "native_cre_runtime_connected": False,
    "controls": {"physical_io": "DENIED_BY_QEMU_LAUNCH", "qmp_tcp_listener": False,
                 "guest_network": "DISABLED", "persistent_drive": "ABSENT"},
    "observations": [], "verdict": "NOT_RUN"
}

class QMP:
    def __init__(self, conn):
        self.conn = conn
        self.file = conn.makefile("rwb", buffering=0)
    def receive(self):
        for _ in range(30):
            data = self.file.readline()
            if not data:
                raise RuntimeError("QMP unexpectedly closed")
            event = json.loads(data)
            if "event" in event:
                report["observations"].append({"type": "event", "name": event["event"]})
                continue
            return event
        raise RuntimeError("QMP response not found")
    def command(self, command):
        msg = (json.dumps({"execute":command},separators=(",", ":"))+"\n").encode()
        self.file.write(msg)
        result = self.receive()
        report["observations"].append({"type":"command","name":command,"result":result})
        return result

proc = None
try:
    if SOCKET.exists():
        SOCKET.unlink()
    argv = ["qemu-system-arm", "-M", "virt", "-cpu", "cortex-a15", "-m", "256",
            "-nodefaults", "-display", "none", "-monitor", "none",
            "-serial", "null", "-nic", "none", "-S",
            "-qmp", f"unix:{SOCKET},server=on,wait=off"]
    report["qemu_args"] = argv[1:]
    report["qemu_version"] = subprocess.check_output(
        ["qemu-system-arm","--version"],text=True,timeout=10).splitlines()[0]
    with (ROOT/"qemu-stderr.log").open("w") as err:
        proc = subprocess.Popen(argv,stdout=subprocess.DEVNULL,stderr=err)
        until = time.monotonic()+12
        while not SOCKET.exists():
            if proc.poll() is not None:
                raise RuntimeError(f"QEMU exited early: {proc.returncode}")
            if time.monotonic()>until:
                raise TimeoutError("QMP socket never appeared")
            time.sleep(0.05)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(8)
            conn.connect(str(SOCKET))
            q = QMP(conn)
            greeting=q.receive()
            if "QMP" not in greeting:
                raise RuntimeError("missing protocol greeting")
            report["qmp_greeting_version"]=greeting["QMP"].get("version",{})
            if "return" not in q.command("qmp_capabilities"):
                raise RuntimeError("QMP capability negotiation rejected")
            initial=q.command("query-status")
            if initial.get("return",{}).get("running") is not False:
                raise RuntimeError("start-paused invariant failed")
            # Unknown command is a protocol negative control, NOT an authorization gate.
            negative=q.command("__cre_invalid_query_r08__")
            if not negative.get("error",{}).get("class")=="CommandNotFound":
                raise RuntimeError("unknown QMP opcode unexpectedly succeeded")
            started=q.command("cont")
            if "return" not in started:
                raise RuntimeError("QEMU resume failed")
            running=q.command("query-status")
            if running.get("return",{}).get("running") is not True:
                raise RuntimeError("QEMU did not enter running state")
            stopped=q.command("stop")
            if "return" not in stopped:
                raise RuntimeError("QEMU stop failed")
            ended=q.command("query-status")
            if ended.get("return",{}).get("running") is not False:
                raise RuntimeError("QEMU did not re-enter stopped state")
            report["state_transitions"] = [
                initial["return"]["status"],running["return"]["status"],ended["return"]["status"]
            ]
            report["negative_command_class"] = negative["error"]["class"]
            q.command("quit")
        proc.wait(timeout=8)
    report["exit_code"] = proc.returncode
    if proc.returncode != 0:
        raise RuntimeError("QEMU did not exit cleanly")
    report["verdict"] = "PASS_REAL_QEMU_QMP_LIFECYCLE_ONLY"
except Exception as exc:
    report["verdict"] = "BLOCKED"
    report["error"] = {"type":type(exc).__name__,"detail":str(exc)[:400]}
finally:
    if proc and proc.poll() is None:
        proc.kill()
        proc.wait(timeout=5)
    (ROOT/"qmp-evidence.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":report["verdict"],
                  "transitions":report.get("state_transitions"),
                  "error":report.get("error")}))
sys.exit(0 if report["verdict"]=="PASS_REAL_QEMU_QMP_LIFECYCLE_ONLY" else 1)
