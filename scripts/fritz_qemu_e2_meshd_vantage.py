#!/usr/bin/env python3
"""Public-safe, original-image-bound FRITZ Mesh daemon static/isolated entry probe.

The two workcells have distinct acceptance ceilings:
  static: bounded ELF/loader/dependency COUNTS from the exact shipped meshd.
  entry: short-lived QEMU userspace process in fresh mount/PID/net namespaces.
This does not implement, enroll, pair, steer, synchronize or rehost FRITZ!Mesh.
No recovered paths/strings/addresses/syscall arguments or vendor bytes persist.
"""
from __future__ import annotations

import argparse
from collections import Counter
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

_HERE = Path(__file__).resolve().parent


def module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, _HERE / filename)
    if spec is None or spec.loader is None:
        raise RuntimeError("required admitted source helper unavailable")
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


census = module("fritz_qemu_mesh_candidate_census", "fritz_qemu_mesh_candidate_census.py")
base = census.base
r1 = module("fritz_qemu_e2_ctlmgr_runtime", "fritz_qemu_e2_ctlmgr_runtime.py")
SCHEMA = "cre.public.fritz-e2-original-meshd-vantage/v1"
LIMIT_SYSCALL_TEXT = 256 * 1024
LIMIT_WALL_SECONDS = 3.0
EXPECTED_MODE = "historical-exact-candidate"
QEMU_IN_ROOT = "/usr/bin/qemu-mips-static"
CPU = "24KEc"
SYSCALL_FAMILIES = {
    "open": ("open", "openat", "access", "stat", "stat64", "lstat",
             "readlink", "readlinkat"),
    "ipc": ("socket", "bind", "connect", "listen", "accept", "sendto",
            "recvfrom", "sendmsg", "recvmsg"),
    "control": ("ioctl", "fcntl", "prctl", "setsockopt", "getsockopt"),
    "memory": ("mmap", "mmap2", "munmap", "mprotect", "brk"),
    "process": ("fork", "clone", "execve", "exit", "exit_group", "wait4"),
}


def exact_candidate(root: Path) -> Path:
    """One regular publicly named MIPS binary, with no path publication."""
    matches = [p for p in base.regular_files(root) if p.name == "meshd"]
    if len(matches) != 1:
        raise ValueError("unqualified candidate cardinality")
    path = matches[0]
    h = base.parse_elf_header(path)
    if not h or (h["class"], h["endian"], h["machineName"]) != (
            "ELF32", "big", "MIPS"):
        raise ValueError("unqualified candidate ABI")
    return path


def checked_readelf(path: Path, option: str) -> str:
    p = subprocess.run(["readelf", "-W", option, str(path)],
                       capture_output=True, text=True, timeout=20)
    if p.returncode != 0 or len(p.stdout) > 2 * 1024 * 1024:
        raise ValueError("bounded ELF tool failure")
    return p.stdout


def standard_library_presence(dynamic: str, root: Path) -> dict:
    """Count potential standard-library file names, never emit originals."""
    names = re.findall(r"\(NEEDED\).*?\[([^\]]{1,160})\]", dynamic)
    standard = ("lib", "usr/lib", "usr/local/lib")
    found = 0
    for name in names:
        if ("/" in name or "\\\\" in name or name in (".", "..")
                or "\x00" in name):
            continue
        if any((root / folder / name).is_file() or
               (root / folder / name).is_symlink() for folder in standard):
            found += 1
    return {
        "neededEntryCount": len(names),
        "namePresentInStandardLibDirs": found,
        "notFoundInStandardLibDirs": len(names) - found,
        "searchScope": "STANDARD_LIB_DIR_NAMES_ONLY",
        "loaderSuccessfullyResolvedImports": "NOT_PROVEN",
        "libraryNamesPublished": False,
    }


def static_shape(path: Path, root: Path) -> dict:
    """Preserve structural COUNTS only. Never return readelf text/names."""
    header = base.parse_elf_header(path)
    if not header:
        raise ValueError("ELF header missing")
    program = checked_readelf(path, "-l")
    dynamic = checked_readelf(path, "-d")
    symbols = checked_readelf(path, "--dyn-syms")
    deps = standard_library_presence(dynamic, root)
    return {
        "elfClass": header["class"],
        "endian": header["endian"],
        "machine": header["machineName"],
        "bytes": path.stat().st_size,
        "interpreterProgramHeaders": len(re.findall(r"^\s*INTERP\s", program, re.M)),
        "loadProgramHeaders": len(re.findall(r"^\s*LOAD\s", program, re.M)),
        "neededLibraryCount": len(re.findall(r"\(NEEDED\)", dynamic)),
        "standardLibNamePresence": deps,
        "relocationEntries": len(re.findall(r"\(REL(?:A)?\)", dynamic)),
        "undefinedDynamicSymbols": len(re.findall(r"^\s*\d+:.*\bUND\b", symbols, re.M)),
        "dynamicSymbolRows": len(re.findall(r"^\s*\d+:\s+[0-9a-fA-F]+\s", symbols, re.M)),
        "libraryNamesPublished": False,
        "rawSymbolsPublished": False,
        "disassemblyPublished": False,
    }


def terminal_signal(returncode: int | None) -> str | None:
    if returncode is None or returncode >= 0:
        return None
    try:
        return signal.Signals(-returncode).name
    except ValueError:
        return "UNKNOWN_SIGNAL"


def syscall_counts(raw: bytes) -> dict:
    """Count bounded QEMU guest syscall lines without publishing arguments."""
    counts = Counter({k: 0 for k in SYSCALL_FAMILIES})
    name_map = {name: family for family, names in SYSCALL_FAMILIES.items()
                for name in names}
    observed = 0
    last_family = "NONE"
    errors = Counter({"ENOENT": 0, "EACCES": 0, "EPERM": 0,
                      "ENOSYS": 0, "EFAULT": 0, "ECONNREFUSED": 0})
    errnos = {2: "ENOENT", 13: "EACCES", 1: "EPERM", 38: "ENOSYS",
              14: "EFAULT", 111: "ECONNREFUSED"}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        # QEMU -strace emits: <pid> <syscall>(...)...
        m = re.match(r"^\s*\d+\s+([A-Za-z0-9_]+)\s*\(", line)
        if not m:
            continue
        observed += 1
        family = name_map.get(m.group(1))
        last_family = family or "other"
        if family:
            counts[family] += 1
        errno = re.search(r"\berrno=(\d{1,3})\b", line)
        if errno:
            label = errnos.get(int(errno.group(1)))
            if label:
                errors[label] += 1
    return {"guestSyscallLinesObserved": observed,
            "lastGuestSyscallFamily": last_family,
            "errnoClassCounts": dict(sorted(errors.items())),
            "familyCounts": dict(sorted(counts.items())),
            "tracePrefixCapped": len(raw) >= LIMIT_SYSCALL_TEXT,
            "syscallArgumentsPublished": False}


def namespace_helper(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve()
    out = Path(args.namespace_result).resolve()
    # Host-net isolation is an acceptance predicate, not a best-effort flag.
    links = subprocess.run(["ip", "-o", "link", "show"],
                           capture_output=True, text=True, timeout=5)
    routes = subprocess.run(["ip", "route", "show", "default"],
                            capture_output=True, text=True, timeout=5)
    if links.returncode or routes.returncode or routes.stdout.strip():
        raise ValueError("network namespace admission refused")
    kinds = []
    for line in links.stdout.splitlines():
        m = re.match(r"\d+:\s+([^:@]+)", line)
        if m:
            kinds.append(m.group(1))
    if sorted(set(kinds)) != ["lo"]:
        raise ValueError("non-loopback interface detected")
    # Do not bring loopback UP: avoid any guest or external packet transport.
    guest = exact_candidate(root)
    rel = "/" + guest.relative_to(root).as_posix()
    if (root / QEMU_IN_ROOT.lstrip("/")).is_symlink():
        raise ValueError("QEMU launcher may not be a symlink")
    raw_out = out.with_suffix(".raw-stdout")
    raw_err = out.with_suffix(".raw-stderr")
    env = {"PATH": "/bin:/sbin:/usr/bin:/usr/sbin", "LANG": "C", "LC_ALL": "C"}
    cmd = ["chroot", str(root), QEMU_IN_ROOT, "-cpu", CPU, "-strace", rel]
    started = time.monotonic()
    with raw_out.open("wb") as so, raw_err.open("wb") as se:
        proc = subprocess.Popen(cmd, stdout=so, stderr=se,
                                start_new_session=True, env=env)
        running = False
        timed_out = False
        try:
            proc.wait(timeout=LIMIT_WALL_SECONDS)
        except subprocess.TimeoutExpired:
            timed_out = True
            running = proc.poll() is None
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
    raw = raw_err.read_bytes()[:LIMIT_SYSCALL_TEXT]
    trace = syscall_counts(raw)
    result = {
        "namespaceOnlyLoopback": True,
        "namespaceNoDefaultRoute": True,
        "networkLoopbackLeftDown": True,
        "guestCpuProfile": CPU,
        "chrootEphemeral": True,
        "originalNamedBinaryQemuInvoked": True,
        "guestSyscallsObserved": trace["guestSyscallLinesObserved"] > 0,
        "guestSyscallSummary": trace,
        "timedOut": timed_out,
        "runningAtTimeout": running,
        "exitClass": ("timed_out" if timed_out else
                      "signal" if proc.returncode < 0 else
                      "exited"),
        "terminalSignalName": terminal_signal(proc.returncode),
        "exitCodeWhenNatural": (proc.returncode
                               if not timed_out and proc.returncode >= 0
                               else None),
        "wallSeconds": round(time.monotonic() - started, 3),
        "stderrBytes": raw_err.stat().st_size,
        "stdoutBytes": raw_out.stat().st_size,
        "rawStdoutRetained": False,
        "rawStderrRetained": False,
        "rawSyscallArgumentsRetained": False,
    }
    # The containing namespace is discarded and all guests retired when
    # its init helper exits; no raw buffers are durable.
    raw_out.unlink()
    raw_err.unlink()
    out.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n",
                   encoding="utf-8")
    return 0


def run_probe(args: argparse.Namespace) -> dict:
    if args.source_class != EXPECTED_MODE:
        raise ValueError("unadmitted source class")
    census.source_binding(args)
    work = Path(args.work_dir).resolve()
    firmware = work / "original" / "firmware.image"
    payload, roots, scratch = (work / "payload", work / "roots", work / "scratch")
    for p in (firmware.parent, payload, roots, scratch):
        p.mkdir(parents=True, exist_ok=True)
    identity = base.download_exact(args.firmware_url,firmware,
         expected_size=args.expected_size,expected_sha256=args.expected_sha256)
    base.extract_outer(firmware,payload)
    root = base.select_root(base.extract_squashfs_roots(payload,roots,scratch))
    binary = exact_candidate(root)
    receipt = {
        "schema": SCHEMA, "mode": args.mode,
        "target": {"sourceClass": EXPECTED_MODE,
                   "observedBytes": identity["bytes"],
                   "observedSha256": identity["sha256"],
                   "acceptedForProductSource": False},
        "binary": {"publicBasename": "meshd",
                   "nameAloneDoesNotProveRole": True,
                   "abi": "ELF32_BIG_ENDIAN_MIPS"},
        "static": None, "entry": None,
        "safety": {"rawVendorBytesPublished": False,
                   "rawPathsPublished": False, "rawSymbolNamesPublished": False,
                   "rawTracePublished": False, "rawHttpBodiesPublished": False,
                   "networkExternalAvailableToGuest": False,
                   "externalRouterContact": False,
                   "nativeMeshMembershipInferred": False,
                   "configurationMutationAuthorized": False,
                   "vendorSourceProvenanceUpgraded": False},
        "claimCeiling": "EXACT_ORIGINAL_MESHD_STATIC_OR_ISOLATED_ENTRY_ONLY",
    }
    if args.mode=="static":
        receipt["static"] = static_shape(binary, root)
        receipt["classification"] = "ORIGINAL_MESHD_ELF_STRUCTURE_OBSERVED"
    else:
        base.normalize_guest_absolute_symlinks(root)
        r1.prepare_qemu_in_root(root)
        ns = work / "meshd-namespace-receipt.json"
        cmd = ["sudo", "-n", "unshare", "--net", "--pid", "--fork",
               "--kill-child", "--mount", "--mount-proc",
               sys.executable, str(Path(__file__).resolve()),
               "--namespace-helper", "--root", str(root),
               "--namespace-result", str(ns)]
        p = subprocess.run(cmd,capture_output=True,text=True,timeout=25)
        if p.returncode or not ns.is_file():
            raise ValueError("isolated guest execution refused")
        receipt["entry"] = json.loads(ns.read_text(encoding="utf-8"))
        if not (receipt["entry"]["namespaceOnlyLoopback"]
                and receipt["entry"]["namespaceNoDefaultRoute"]):
            raise ValueError("guest isolation observation mismatch")
        receipt["classification"] = (
            "ORIGINAL_MESHD_ISOLATED_GUEST_SYSCALL_OBSERVED"
            if receipt["entry"]["guestSyscallsObserved"]
            else "ORIGINAL_MESHD_ISOLATED_QEMU_ENTRY_ATTEMPT_ONLY"
        )
    receipt["oracleSatisfied"] = True  # only identity/isolation/evidence oracle
    receipt["nativeMeshServiceReady"] = False
    receipt["nativeMeshProtocolRecovered"] = False
    return receipt


def main(argv: list[str] | None = None) -> int:
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--firmware-url")
    p.add_argument("--expected-size",type=int)
    p.add_argument("--expected-sha256")
    p.add_argument("--source-class",choices=(EXPECTED_MODE,))
    p.add_argument("--mode",choices=("static","entry"))
    p.add_argument("--work-dir")
    p.add_argument("--receipt")
    p.add_argument("--namespace-helper",action="store_true")
    p.add_argument("--root")
    p.add_argument("--namespace-result")
    args=p.parse_args(argv)
    if args.namespace_helper:
        if not args.root or not args.namespace_result:
            raise SystemExit("helper requires scoped root and result")
        return namespace_helper(args)
    rp=Path(args.receipt)
    rp.parent.mkdir(parents=True,exist_ok=True)
    try:
        if any(v is None for v in (args.firmware_url,args.expected_size,
                args.expected_sha256,args.source_class,args.work_dir,args.mode)):
            raise ValueError("required source binding incomplete")
        result=run_probe(args)
        code=0
    except Exception as exc:
        # Never pass exception messages from proprietary data to logs/receipts.
        result={"schema":SCHEMA,"mode":args.mode,
            "classification":"SOURCE_OR_ISOLATION_NOT_QUALIFIED",
            "oracleSatisfied":False,"failureClass":type(exc).__name__,
            "nativeMeshServiceReady":False,"nativeMeshProtocolRecovered":False,
            "safety":{"rawVendorBytesPublished":False,
                      "externalRouterContact":False,
                      "configurationMutationAuthorized":False},
            "claimCeiling":"NONE"}
        code=3
    with rp.open("x",encoding="utf-8") as f:
        json.dump(result,f,sort_keys=True,indent=2)
        f.write("\n")
    print(json.dumps({"classification":result["classification"],
        "oracleSatisfied":result["oracleSatisfied"]},sort_keys=True))
    return code


if __name__=="__main__":
    raise SystemExit(main())
