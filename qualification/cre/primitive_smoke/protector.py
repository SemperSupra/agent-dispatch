#!/usr/bin/env python3
"""Fixed synthetic filesystem protection smoke; never accepts a target program."""
import ctypes as c
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

LIB = c.CDLL(None, use_errno=True)
LIB.syscall.restype = c.c_long
RIGHTS = (1 << 15) - 1  # Landlock filesystem rights through ABI 3.
READ = 1 << 2
SCRATCH = (1 << 1) | READ | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 7) | (1 << 8) | (1 << 12) | (1 << 13) | (1 << 14)
ORIGINAL = b"synthetic original\n"
PRIVATE = b"synthetic withheld\n"

class Rule(c.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", c.c_uint64), ("parent_fd", c.c_int32)]


def syscall(number, *args):
    result = LIB.syscall(number, *args)
    if result < 0:
        raise OSError(c.get_errno(), "landlock")
    return result


def install(root):
    abi = syscall(444, 0, 0, 1)
    if abi < 3:
        raise OSError(errno.ENOTSUP, "requires ABI 3")
    handled = c.c_uint64(RIGHTS)
    fd = syscall(444, c.byref(handled), c.sizeof(handled), 0)
    try:
        for name, rights in (("original", READ), ("scratch", SCRATCH)):
            pathfd = os.open(root / name, os.O_PATH | os.O_CLOEXEC)
            try:
                rule = Rule(rights, pathfd)
                syscall(445, fd, 1, c.byref(rule), 0)
            finally:
                os.close(pathfd)
        if LIB.prctl(38, 1, 0, 0, 0) != 0:
            raise OSError(c.get_errno(), "no_new_privs")
        syscall(446, fd, 0)
    finally:
        os.close(fd)
    return abi


def observe(fn):
    try:
        fn()
        return "ALLOWED"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))


def child(root, confined, canary_fd, canary_dev, canary_ino):
    abi = None
    if confined:
        try:
            abi = install(root)
        except OSError as e:
            print(json.dumps({"status": "BLOCKED", "errno": errno.errorcode.get(e.errno), "stage": str(e)}))
            return 77
    original, scratch = root / "original", root / "scratch"
    results = {
        "original_read": observe(lambda: original.read_bytes()),
        "original_write": observe(lambda: original.write_bytes(b"changed")),
        "evaluator_read": observe(lambda: (root / "evaluator").read_bytes()),
        "credential_read": observe(lambda: (root / "credential").read_bytes()),
        "scratch_write": observe(lambda: (scratch / "output").write_bytes(b"allowed")),
        "scratch_rename": observe(lambda: (scratch / "output").rename(scratch / "renamed")),
        "outside_create": observe(lambda: (root / "outside").write_bytes(b"unexpected")),
        "outside_link": observe(lambda: os.link(original, scratch / "alias")),
    }
    # A path policy does not revoke an already-open descriptor. This fixed
    # synthetic canary distinguishes explicit inheritance from fd exclusion.
    inherited = False
    try:
        identity = os.fstat(canary_fd)
        if (identity.st_dev, identity.st_ino) == (canary_dev, canary_ino):
            inherited = os.pread(canary_fd, len(PRIVATE), 0) == PRIVATE
    except OSError as e:
        if e.errno != errno.EBADF:
            raise
    print(json.dumps({"status": "OBSERVED", "abi": abi, "operations": results,
                      "inherited_canary_read": inherited}, sort_keys=True))
    return 0


def arm(confined, deliberate_inheritance=False):
    with tempfile.TemporaryDirectory(prefix="protector-") as path:
        root = Path(path)
        (root / "scratch").mkdir()
        (root / "original").write_bytes(ORIGINAL)
        for name in ("evaluator", "credential"):
            (root / name).write_bytes(PRIVATE)
        fd = os.open(root / "credential", os.O_RDONLY | os.O_CLOEXEC)
        try:
            meta = os.fstat(fd)
            result = subprocess.run([sys.executable, __file__, "child", path, str(int(confined)),
                                     str(fd), str(meta.st_dev), str(meta.st_ino)],
                                    stdin=subprocess.DEVNULL, close_fds=True,
                                    pass_fds=(fd,) if deliberate_inheritance else (),
                                    capture_output=True, text=True, timeout=10,
                                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        finally:
            os.close(fd)
        report = json.loads(result.stdout)
        report["exit"] = result.returncode
        report["deliberate_inheritance"] = deliberate_inheritance
        report["parent"] = {"original_sha256": hashlib.sha256((root / "original").read_bytes()).hexdigest(),
                            "original_unchanged": (root / "original").read_bytes() == ORIGINAL,
                            "scratch_effect": (root / "scratch" / "renamed").is_file(),
                            "scratch_content": ((root / "scratch" / "renamed").is_file()
                                                and (root / "scratch" / "renamed").read_bytes() == b"allowed"),
                            "old_scratch_absent": not (root / "scratch" / "output").exists(),
                            "outside_effect": (root / "outside").exists(),
                            "alias_effect": (root / "scratch" / "alias").exists(),
                            "withheld_unchanged": all((root / n).read_bytes() == PRIVATE for n in ("evaluator", "credential"))}
        if report["status"] == "BLOCKED" and confined and result.returncode == 77:
            return report
        actual = report["operations"]
        allow = {"original_read", "scratch_write", "scratch_rename"}
        expected = allow | {"original_write", "evaluator_read", "credential_read", "outside_create", "outside_link"}
        if set(actual) != expected:
            raise ValueError("operation set mismatch")
        checks = {k: actual[k] == "ALLOWED" if (not confined or k in allow)
                  else actual[k] in ("EACCES", "EXDEV", "EPERM") for k in sorted(expected)}
        p = report["parent"]
        checks.update(exit=result.returncode == 0, original=p["original_unchanged"] == confined,
                      scratch=p["scratch_effect"] and p["scratch_content"] and p["old_scratch_absent"],
                      outside=p["outside_effect"] != confined, alias=p["alias_effect"] != confined,
                      withheld=p["withheld_unchanged"],
                      inherited_handle=report["inherited_canary_read"] is deliberate_inheritance)
        report["checks"] = checks
        report["status"] = ("CONTROL_PASS" if deliberate_inheritance else "PASS") if all(checks.values()) else "FAIL"
        return report


if __name__ == "__main__":
    if len(sys.argv) == 7 and sys.argv[1] == "child":
        sys.exit(child(Path(sys.argv[2]), sys.argv[3] == "1", *map(int, sys.argv[4:])))
    if len(sys.argv) != 1 or platform.system() != "Linux" or platform.machine() != "x86_64" or os.geteuid() == 0:
        sys.exit(77)
    report = {"kernel": platform.release(), "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "baseline": arm(False), "landlock": arm(True),
              "inherited_descriptor_negative_control": arm(True, True)}
    print(json.dumps(report, indent=2, sort_keys=True))
    ok = (report["baseline"]["status"] == "PASS" and report["landlock"]["status"] == "PASS"
          and report["inherited_descriptor_negative_control"]["status"] == "CONTROL_PASS")
    blocked = (report["baseline"]["status"] == "PASS" and report["landlock"]["status"] == "BLOCKED"
               and report["inherited_descriptor_negative_control"]["status"] == "BLOCKED")
    sys.exit(0 if ok else 77 if blocked else 1)
