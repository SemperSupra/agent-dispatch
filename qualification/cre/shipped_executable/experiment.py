#!/usr/bin/env python3
"""Bounded real shipped executable experiment; only fixed-shape receipts leave the sandbox."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

PIN = "267ef427337d2141736ad6ed5d9389722a6a1234dd590bb7d4ebf11a00616c0d"
SIZE = 42393600
URL = "https://avm.ottertel.de/fritzbox/fritzbox-7590/deutschland/fritz.os/FRITZ.Box_7590-08.25.image"
DATA = b"CRE public test input\n"
CASES = (("read-a", "payload"), ("read-b", "payload"), ("denied", "denied"),
         ("missing", "missing"), ("discarded", "payload"))
QEMU = "/usr/bin/qemu-mips-static"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def prepare(work):
    # Reuse the exact-input and extraction library, not its verbose receipt.
    sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))
    import fritz_qemu_user_probe as base
    stock = work / "image"
    base.acquire_exact(stock, url=URL, expected_size=SIZE, expected_sha256=PIN)
    payload, roots, scratch = (work / x for x in ("outer", "roots", "scratch"))
    base.extract_outer(stock, payload)
    root = base.select_root(base.extract_squashfs_roots(payload, roots, scratch))
    exe = root / "bin/busybox"
    header = base.parse_elf_header(exe)
    if not exe.is_file() or exe.is_symlink() or not header or header["machine"] != 8 or header["endian"] != "big":
        raise ValueError("unexpected candidate")
    before = base.sha256_file(exe)
    base.normalize_guest_absolute_symlinks(root)
    root.rename(work / "stock")
    if base.sha256_file(work / "stock/bin/busybox") != before:
        raise ValueError("executable changed")
    fixture = work / "fixture"
    fixture.mkdir(mode=0o755)
    fixture.chmod(0o755)  # Explicit despite private host workdir umask.
    for name, mode in (("payload", 0o444), ("denied", 0o000)):
        p = fixture / name
        p.write_bytes(DATA)
        p.chmod(mode)
    # Keep firmware, extracted files and source outside the image build context.
    (work / "pin.json").write_text(json.dumps({"imageSha256": PIN, "imageBytes": SIZE, "subjectSha256": before}))
    if base.sha256_file(stock) != PIN:
        raise ValueError("archive changed")


def trace_facts(text, path):
    # Only fixed target open/read/write results. Never publish raw trace.
    opens = []
    for i, line in enumerate(text.splitlines()):
        m = re.match(r'^\s*(\d+)\s+(?:openat|open)\(.*?"' + re.escape(path) + r'".*?\)\s+=\s+(-?\d+)(?:\s+([A-Z0-9]+))?', line)
        if m:
            opens.append((i, m[1], int(m[2]), m[3]))
    if len(opens) != 1:
        return False, False, "UNRESOLVED"
    index, pid, fd, error = opens[0]
    if fd < 0:
        return False, False, error if error in ("ENOENT", "EACCES") else "OTHER"
    reads = writes = 0
    for line in text.splitlines()[index + 1:]:
        m = re.match(r'^\s*' + pid + r'\s+(read|write|close)\((\d+),?.*?\)\s+=\s+(-?\d+)', line)
        if not m:
            continue
        op, desc, result = m[1], int(m[2]), int(m[3])
        if op == "close" and desc == fd:
            break
        if op == "read" and desc == fd and result > 0:
            reads += result
        if op == "write" and desc == 1 and result > 0:
            writes += result
    return True, reads == len(DATA) and writes == len(DATA), "NONE"


ERROR_CLASSES = ("NONE", "PTRACE_DENIED", "LOADER_PATH", "APPLET_MISSING", "PERMISSION", "SIGILL", "OTHER", "TIMEOUT")


def stderr_class(data):
    data = data.lower()
    if not data:
        return "NONE"
    if b"ptrace" in data and (b"not permitted" in data or b"denied" in data):
        return "PTRACE_DENIED"
    if b"could not open" in data or b"error while loading shared libraries" in data or b"can't load library" in data or b"cannot open shared object" in data:
        return "LOADER_PATH"
    if b"applet not found" in data:
        return "APPLET_MISSING"
    if b"permission denied" in data or b"operation not permitted" in data:
        return "PERMISSION"
    if b"illegal instruction" in data or b"uncaught target signal 4" in data:
        return "SIGILL"
    return "OTHER"


def preflight():
    cmd = [QEMU, "-cpu", "24KEc", "-L", "/stock", "/stock/bin/busybox"]
    checks = []
    for name, args in (("true", ["true"]), ("cat", ["cat", "/fixture/payload"])):
        try:
            cp = subprocess.run(cmd + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=10, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, check=False)
            checks.append({"case": name, "exitCode": cp.returncode,
                           "expectedOutput": cp.stdout == (b"" if name == "true" else DATA),
                           "stderrClass": stderr_class(cp.stderr)})
        except subprocess.TimeoutExpired:
            checks.append({"case": name, "exitCode": -999, "expectedOutput": False, "stderrClass": "TIMEOUT"})
    return checks


def startup_diagnostics():
    # Only generic access predicates and guest trace presence/exit; no paths,
    # syscall operands, guest bytes, or arbitrary diagnostics leave the runner.
    access = {"rootTraversable": os.access("/stock", os.X_OK),
              "subjectReadable": os.access("/stock/bin/busybox", os.R_OK),
              "subjectExecutable": os.access("/stock/bin/busybox", os.X_OK),
              "fixtureReadable": os.access("/fixture/payload", os.R_OK)}
    checks = []
    for name, options in (("default-cpu", []), ("guest-trace", ["-cpu", "24KEc", "-strace"])):
        cmd = [QEMU] + options + ["-L", "/stock", "/stock/bin/busybox", "true"]
        try:
            cp = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=10, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, check=False)
            data = cp.stderr.decode("utf-8", errors="replace") if name == "guest-trace" else ""
            syscall = bool(re.search(r"(?m)^\s*\d+\s+[A-Za-z_][A-Za-z_0-9]*\(", data))
            explicit_exit = bool(re.search(r"(?m)^\s*\d+\s+exit(?:_group)?\(", data))
            checks.append({"case": name, "exitCode": cp.returncode, "emptyStdout": not cp.stdout,
                           "stderrClass": stderr_class(cp.stderr) if name != "guest-trace" else "NONE",
                           "guestSyscallObserved": syscall, "guestExitObserved": explicit_exit})
        except subprocess.TimeoutExpired:
            checks.append({"case": name, "exitCode": -999, "emptyStdout": False,
                           "stderrClass": "TIMEOUT", "guestSyscallObserved": False, "guestExitObserved": False})
    return {"access": access, "checks": checks}


def observe():
    if os.geteuid() == 0:
        raise ValueError("root execution forbidden")
    result = []
    for name, file in CASES:
        path = "/fixture/" + file
        trace = Path("/tmp") / (name + ".trace")
        capture = name != "discarded"
        cmd = ["strace", "-f", "-qq", "-s", "0",
               "-e", "trace=open,openat,read,write,close,exit_group",
               "-o", str(trace) if capture else "/dev/null",
               QEMU, "-cpu", "24KEc", "-L", "/stock", "/stock/bin/busybox", "cat", path]
        try:
            cp = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=15, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, check=False)
            exit_code = cp.returncode
            err_class = stderr_class(cp.stderr)
            effect = "EXACT" if cp.stdout == DATA else "EMPTY" if not cp.stdout else "OTHER"
        except subprocess.TimeoutExpired:
            exit_code, effect, err_class = -999, "UNKNOWN", "TIMEOUT"
        raw = trace.read_text(errors="replace") if capture and trace.is_file() else ""
        opened, lineage, error = trace_facts(raw, path)
        trace.unlink(missing_ok=True)
        result.append({"case": name, "exitCode": exit_code, "receiver": effect,
                       "capture": capture, "stderrClass": err_class, "tracePresent": bool(raw),
                       "targetOpened": opened, "readWriteLineage": lineage, "errno": error})
    print(json.dumps({"preflight": preflight(), "startup": startup_diagnostics(), "arms": result}, separators=(",", ":")))


def verify(work, observed, output, rc, source):
    receipt = {"schemaVersion": 1, "experiment": "shipped-executable-observation/v1",
               "sourceSha": source, "sourceClass": "THIRD_PARTY_ARCHIVE_CANDIDATE",
               "vendorSourceProvenance": "NOT_ESTABLISHED", "productAdmission": False,
               "mutationAuthority": "NONE", "classification": "HARNESS_FAILURE", "arms": []}
    try:
        if not re.fullmatch(r"[0-9a-f]{40}", source):
            raise ValueError("source")
        pin = json.loads((work / "pin.json").read_text())
        if set(pin) != {"imageSha256", "imageBytes", "subjectSha256"} or pin["imageSha256"] != PIN or pin["imageBytes"] != SIZE or not re.fullmatch(r"[0-9a-f]{64}", pin["subjectSha256"]):
            raise ValueError("pin")
        # Independent host readback of the original image and unchanged shipped executable.
        for p, expected in ((work / "image", PIN), (work / "stock/bin/busybox", pin["subjectSha256"])):
            with p.open("rb") as f:
                if hashlib.file_digest(f, "sha256").hexdigest() != expected:
                    raise ValueError("identity")
        receipt["identity"] = pin
        receipt["sandboxExitCode"] = rc
        if rc != 0 or observed.stat().st_size > 8192:
            raise ValueError("sandbox")
        document = json.loads(observed.read_text())
        if not isinstance(document, dict) or set(document) != {"preflight", "startup", "arms"}:
            raise ValueError("document")
        controls = document["preflight"]
        if not isinstance(controls, list) or len(controls) != 2:
            raise ValueError("preflight")
        for control, name in zip(controls, ("true", "cat")):
            if not isinstance(control, dict) or set(control) != {"case", "exitCode", "expectedOutput", "stderrClass"} or control["case"] != name or type(control["exitCode"]) is not int or not -999 <= control["exitCode"] <= 255 or type(control["expectedOutput"]) is not bool or control["stderrClass"] not in ERROR_CLASSES:
                raise ValueError("control shape")
        receipt["preflight"] = controls
        startup = document["startup"]
        if not isinstance(startup, dict) or set(startup) != {"access", "checks"}:
            raise ValueError("startup shape")
        access = startup["access"]
        if not isinstance(access, dict) or set(access) != {"rootTraversable", "subjectReadable", "subjectExecutable", "fixtureReadable"} or any(type(v) is not bool for v in access.values()):
            raise ValueError("access shape")
        checks = startup["checks"]
        if not isinstance(checks, list) or len(checks) != 2:
            raise ValueError("startup checks")
        for check, name in zip(checks, ("default-cpu", "guest-trace")):
            if not isinstance(check, dict) or set(check) != {"case", "exitCode", "emptyStdout", "stderrClass", "guestSyscallObserved", "guestExitObserved"} or check["case"] != name or type(check["exitCode"]) is not int or not -999 <= check["exitCode"] <= 255 or check["stderrClass"] not in ERROR_CLASSES or any(type(check[k]) is not bool for k in ("emptyStdout", "guestSyscallObserved", "guestExitObserved")):
                raise ValueError("startup check")
        receipt["startup"] = startup
        arms = document["arms"]
        if not isinstance(arms, list) or len(arms) != len(CASES):
            raise ValueError("arms")
        safe = []
        for arm, (name, _) in zip(arms, CASES):
            if not isinstance(arm, dict) or set(arm) != {"case", "exitCode", "receiver", "capture", "stderrClass", "tracePresent", "targetOpened", "readWriteLineage", "errno"}:
                raise ValueError("shape")
            if arm["case"] != name or type(arm["exitCode"]) is not int or not -999 <= arm["exitCode"] <= 255:
                raise ValueError("case")
            if arm["stderrClass"] not in ERROR_CLASSES or arm["receiver"] not in ("EXACT", "EMPTY", "OTHER", "UNKNOWN") or arm["errno"] not in ("NONE", "ENOENT", "EACCES", "OTHER", "UNRESOLVED"):
                raise ValueError("enum")
            if any(type(arm[k]) is not bool for k in ("capture", "tracePresent", "targetOpened", "readWriteLineage")) or arm["capture"] != (name != "discarded"):
                raise ValueError("bool")
            actual = arm["exitCode"] == 0 and arm["receiver"] == "EXACT"
            match = actual and arm["capture"] and arm["tracePresent"] and arm["targetOpened"] and arm["readWriteLineage"]
            expected_error = {"denied": "EACCES", "missing": "ENOENT"}.get(name)
            refused = expected_error is not None and arm["exitCode"] > 0 and arm["receiver"] == "EMPTY" and arm["capture"] and arm["tracePresent"] and not arm["targetOpened"] and arm["errno"] == expected_error
            outcome = "MATCH" if match else "REFUSED" if refused else "UNKNOWN"
            qualified = (match if name.startswith("read") else refused if expected_error else actual and not arm["capture"] and not arm["tracePresent"] and outcome == "UNKNOWN")
            safe.append(dict(arm, observation=outcome, expectedResult=bool(qualified)))
        receipt["arms"] = safe
        receipt["classification"] = "PASS" if all(a["expectedResult"] for a in safe) and all(a["exitCode"] == 0 and a["expectedOutput"] for a in controls) else "EXPERIMENT_FAILED"
    except Exception:
        pass  # No arbitrary paths, errors, stdout, trace or firmware contents in receipt.
    output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(receipt["classification"])
    return 0 if receipt["classification"] == "PASS" else 2


def main():
    try:
        if sys.argv[1] == "prepare":
            prepare(Path(sys.argv[2]))
            return 0
        if sys.argv[1] == "observe":
            observe()
            return 0
        if sys.argv[1] == "verify":
            return verify(Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4]), int(sys.argv[5]), sys.argv[6])
    except Exception:
        print("BOUNDED_STAGE_FAILURE", file=sys.stderr)
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
