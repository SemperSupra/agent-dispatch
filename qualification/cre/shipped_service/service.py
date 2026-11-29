#!/usr/bin/env python3
"""Observe a shipped HTTP applet using one disposable, loopback-only service per arm."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "shipped_executable"))
from experiment import PIN, SIZE, DATA, QEMU

PORT = 18080
CASES = (("read-a", "payload"), ("read-b", "payload"),
         ("denied", "denied"), ("missing", "missing"), ("discarded", "payload"))
SUBJECT = "/stock/bin/busybox"
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}


def trace_witness(raw):
    """Require listener bind/listen and accept for the same observed PID/FD.
    Unrecognized shapes never count as a witness. No raw lines exported.
    """
    rows = raw.splitlines()
    binds = []
    for i, line in enumerate(rows):
        m = re.match(r'^\s*(\d+)\s+bind\((\d+),.*sin_port=htons\(18080\).*sin_addr=inet_addr\("127\.0\.0\.1"\).*?\)\s+=\s+0(?:\s|$)', line)
        if m:
            binds.append((i, m[1], m[2]))
    if len(binds) != 1:
        return False, False, False
    index, pid, fd = binds[0]
    listened = False
    for line in rows[index + 1:]:
        if re.match(r'^\s*' + pid + r'\s+close\(' + fd + r'\)\s+=\s+0(?:\s|$)', line):
            break
        if re.match(r'^\s*' + pid + r'\s+listen\(' + fd + r',.*?\)\s+=\s+0(?:\s|$)', line):
            listened = True
        elif listened and re.match(r'^\s*' + pid + r'\s+accept(?:4)?\(' + fd + r',.*?\)\s+=\s+[0-9]+(?:\s|$)', line):
            return True, True, True
    return True, listened, False


def selftest():
    bind = '7 bind(3, {sa_family=AF_INET, sin_port=htons(18080), sin_addr=inet_addr("127.0.0.1")}, 16) = 0\n'
    listen = "7 listen(3, 9) = 0\n"
    accept = "7 accept(3, NULL, NULL) = 4\n"
    cases = ((bind+listen+accept, (True,True,True)),
             (bind+listen+accept.replace("accept(3","accept4(3"), (True,True,True)),
             (bind+accept, (True,False,False)),
             (bind+listen+accept.replace("7 accept","8 accept"), (True,True,False)),
             (bind+listen+accept.replace("accept(3","accept(9"), (True,True,False)),
             (bind+listen+"7 close(3) = 0\n"+accept, (True,True,False)),
             (bind.replace("127.0.0.1","0.0.0.0")+listen+accept,(False,False,False)),
             (bind+bind+listen+accept,(False,False,False)),
             ("", (False,False,False)))
    for raw, expected in cases:
        if trace_witness(raw) != expected:
            raise ValueError("listener witness control")
    print("9 listener witness controls passed")
    return 0


def request_once(proc, path):
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline and proc.poll() is None:
        conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=0.5)
        try:
            conn.connect()
        except OSError:
            conn.close()
            time.sleep(0.05)
            continue
        try:
            conn.request("GET", "/" + path, headers={"Connection": "close"})
            resp = conn.getresponse()
            body = resp.read(2049)
            return resp.status, body == DATA, DATA in body, len(body) > 2048
        except (OSError, http.client.HTTPException):
            return 0, False, False, False
        finally:
            conn.close()
    return 0, False, False, False


def stop(proc):
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=2)
    return proc.poll() is not None


def observe():
    if os.geteuid() == 0 or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise ValueError("isolation")
    command = [QEMU, "-cpu", "24KEc", "-L", "/stock", SUBJECT]
    cp = subprocess.run(command+["--list"], capture_output=True, timeout=10, env=ENV)
    applet = "PRESENT" if cp.returncode == 0 and b"httpd" in cp.stdout.splitlines() else "ABSENT" if cp.returncode == 0 else "UNKNOWN"
    del cp
    document = {"applet": applet, "loopbackOnly": True, "arms": []}
    if applet != "PRESENT":
        print(json.dumps(document))
        return
    for name, target in CASES:
        capture = name != "discarded"
        trace = Path("/tmp") / (name + ".trace")
        cmd = ["strace", "-f", "-qq", "-s", "0",
               "-e", "trace=bind,listen,accept,accept4,close,exit_group",
               "-o", str(trace) if capture else "/dev/null"] + command + [
               "httpd", "-f", "-p", "127.0.0.1:18080", "-h", "/fixture", "-c", "/fixture/httpd.conf"]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True, cwd="/fixture", env=ENV)
        try:
            code, exact, contains, truncated = request_once(proc, target)
        finally:
            retired = stop(proc)
        raw = trace.read_text(errors="replace") if capture and trace.is_file() else ""
        bound, listened, accepted = trace_witness(raw)
        trace.unlink(missing_ok=True)
        document["arms"].append({"case": name, "httpStatus": code, "exactBody": exact,
                                 "containsFixture": contains, "truncated": truncated,
                                 "capture": capture, "tracePresent": bool(raw),
                                 "bound": bound, "listened": listened, "accepted": accepted,
                                 "launcherReaped": retired})
    print(json.dumps(document, separators=(",", ":")))


def hash_file(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify(work, observed, output, rc, source):
    result = {"schemaVersion": 1, "experiment": "shipped-loopback-service/v1",
              "sourceSha": source, "sourceClass": "THIRD_PARTY_ARCHIVE_CANDIDATE",
              "vendorSourceProvenance": "NOT_ESTABLISHED", "productAdmission": False,
              "mutationAuthority": "NONE", "classification": "HARNESS_FAILURE", "arms": []}
    try:
        if not re.fullmatch(r"[0-9a-f]{40}", source):
            raise ValueError("source")
        pin = json.loads((work / "pin.json").read_text())
        if set(pin) != {"imageSha256", "imageBytes", "subjectSha256"} or pin["imageSha256"] != PIN or pin["imageBytes"] != SIZE or not re.fullmatch(r"[0-9a-f]{64}", pin["subjectSha256"]):
            raise ValueError("pin")
        if (work / "image").stat().st_size != SIZE or hash_file(work/"image") != PIN or hash_file(work/"stock/bin/busybox") != pin["subjectSha256"]:
            raise ValueError("identity")
        result["identity"] = pin
        result["sandboxExitCode"] = rc
        if rc != 0 or observed.stat().st_size > 8192:
            raise ValueError("sandbox")
        doc = json.loads(observed.read_text())
        if set(doc) != {"applet", "loopbackOnly", "arms"} or doc["loopbackOnly"] is not True or doc["applet"] not in ("PRESENT","ABSENT","UNKNOWN"):
            raise ValueError("shape")
        result["applet"] = doc["applet"]
        result["loopbackOnly"] = True
        arms = doc["arms"]
        if doc["applet"] != "PRESENT":
            if arms != []:
                raise ValueError("unexpected execution")
            result["classification"] = "APPLET_NOT_AVAILABLE" if doc["applet"] == "ABSENT" else "APPLET_INVENTORY_UNRESOLVED"
        else:
            if not isinstance(arms,list) or len(arms) != len(CASES):
                raise ValueError("arms")
            safe = []
            bools = ("exactBody","containsFixture","truncated","capture","tracePresent","bound","listened","accepted","launcherReaped")
            for a,(name,_) in zip(arms,CASES):
                if set(a) != {"case","httpStatus",*bools} or a["case"] != name or any(type(a[k]) is not bool for k in bools):
                    raise ValueError("arm shape")
                if type(a["httpStatus"]) is not int or not (a["httpStatus"] == 0 or 100 <= a["httpStatus"] <= 599) or a["capture"] != (name != "discarded"):
                    raise ValueError("arm value")
                effect = a["httpStatus"] == 200 and a["exactBody"] and a["containsFixture"] and not a["truncated"]
                witness = all(a[k] for k in ("capture","tracePresent","bound","listened","accepted"))
                denied = a["httpStatus"] in (403,404) and not a["containsFixture"] and not a["truncated"]
                status = "MATCH" if effect and witness else "REFUSED" if denied and witness else "UNKNOWN"
                expected = (status == "MATCH" if name.startswith("read") else status == "REFUSED" if name in ("denied","missing") else effect and status == "UNKNOWN" and not a["tracePresent"])
                safe.append(dict(a, observation=status, expectedResult=bool(expected and a["launcherReaped"])))
            result["arms"] = safe
            result["classification"] = "PASS" if all(a["expectedResult"] for a in safe) else "EXPERIMENT_FAILED"
    except Exception:
        pass
    output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(result["classification"])
    return 0 if result["classification"] == "PASS" else 2


def main():
    try:
        if sys.argv[1] == "selftest":
            return selftest()
        if sys.argv[1] == "observe":
            observe()
            return 0
        if sys.argv[1] == "verify":
            return verify(Path(sys.argv[2]),Path(sys.argv[3]),Path(sys.argv[4]),int(sys.argv[5]),sys.argv[6])
    except Exception:
        print("BOUNDED_STAGE_FAILURE",file=sys.stderr)
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
