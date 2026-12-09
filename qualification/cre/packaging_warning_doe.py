#!/usr/bin/env python3
"""Offline synthetic dpkg documentation-link DOE. No host package install.

Requires Linux, Python 3, dpkg, dpkg-deb, update-alternatives. Run as a
normal user. All package data and alternative state live in temporary roots;
no network, sudo, maintainer scripts, or actual runner-image mutation.
JSON stdout; exit 0 = explicit controls matched, 1 = mismatch/error,
2 = prerequisite missing. Default configuration is measured, not assumed.
"""
import argparse
import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

EXE = "/usr/bin/vhe-doc-control"
MAN = "/usr/share/man/man1/vhe-doc-control.1.gz"
MASTER = "/usr/bin/vhe-doc"
SLAVE = "/usr/share/man/man1/vhe-doc.1.gz"
TOOLS = ("dpkg", "dpkg-deb", "update-alternatives")


def run(*args):
    return subprocess.run(args, text=True, capture_output=True, timeout=30,
                          env={**os.environ, "LC_ALL": "C"})


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def probe(root, deb, name, filters, expected):
    p = root / name
    for folder in ("var/lib/dpkg/updates", "var/lib/dpkg/info",
                   "var/lib/dpkg/alternatives", "etc/alternatives",
                   "usr/bin", "usr/share/man/man1"):
        (p / folder).mkdir(parents=True, exist_ok=True)
    (p / "var/lib/dpkg/status").touch()
    a = run("dpkg", "--root=" + str(p), "--force-not-root", "--force-bad-path",
            *filters, "--unpack", str(deb))
    require(a.returncode == 0, "fixture unpack failed: " + name)
    b = run("update-alternatives", "--root", str(p), "--install", MASTER,
            "vhe-doc", EXE, "10", "--slave", SLAVE, "vhe-doc.1.gz", MAN)
    e, m, master, slave = ((p / EXE[1:]).is_file(), (p / MAN[1:]).is_file(),
                            (p / MASTER[1:]).is_symlink(), (p / SLAVE[1:]).is_symlink())
    good = False
    if master:
        good = (os.readlink(p / MASTER[1:]) == "/etc/alternatives/vhe-doc"
                and (p / "etc/alternatives/vhe-doc").is_symlink()
                and os.readlink(p / "etc/alternatives/vhe-doc") == EXE
                and e and run(str(p / EXE[1:])).returncode == 0)
    warning = "warning: skip creation" in b.stderr and MAN in b.stderr
    missing = "error: alternative path" in b.stderr and EXE in b.stderr
    observed = [e, m, b.returncode, master, slave, good, warning, missing]
    return {"case": name, "observed": observed, "expected": expected,
            "matched": None if expected is None else observed == expected}


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    result = {"schema": "vhe.packaging-warning-doe/1", "scope": "synthetic package only",
              "fields": ["executable", "manpage", "exit", "master_link", "slave_link",
                         "executable_link_verified", "documentation_warning", "missing_executable_error"]}
    absent = [x for x in TOOLS if shutil.which(x) is None]
    if absent:
        result.update(status="NOT_RUN", missing_tools=absent)
        print(json.dumps(result, sort_keys=True)); return 2
    try:
        result["dpkg_version"] = run("dpkg", "--version").stdout.splitlines()[0]
        with tempfile.TemporaryDirectory(prefix="vhe-packaging-") as temp:
            root = Path(temp); pkg = root / "pkg"
            (pkg / "DEBIAN").mkdir(parents=True)
            (pkg / "DEBIAN/control").write_text(
                "Package: vhe-doc-control\nVersion: 1.0\nArchitecture: all\n"
                "Maintainer: Test <example@example.invalid>\nDescription: Synthetic fixture\n")
            exe, man = pkg / EXE[1:], pkg / MAN[1:]
            exe.parent.mkdir(parents=True); exe.write_text("#!/bin/sh\nexit 0\n"); exe.chmod(0o755)
            man.parent.mkdir(parents=True); man.write_bytes(gzip.compress(b".TH VHE-DOC 1\n", mtime=0))
            deb = root / "fixture.deb"
            require(run("dpkg-deb", "--build", str(pkg), str(deb)).returncode == 0, "fixture build failed")
            ie, ee = "--path-include=" + EXE, "--path-exclude=" + EXE
            im, em = "--path-include=" + MAN, "--path-exclude=/usr/share/man/*"
            present = [True, True, 0, True, True, True, False, False]
            docs_missing = [True, False, 0, True, False, True, True, False]
            exe_missing = [False, True, 2, False, False, False, False, True]
            both_missing = [False, False, 2, False, False, False, False, True]
            arms = [("host_default", [], None), ("include_both", [ie, im], present),
                    ("exclude_docs", [ie, em], docs_missing),
                    ("exclude_then_include_docs", [ie, em, im], present),
                    ("include_then_exclude_docs", [ie, im, em], docs_missing),
                    ("exclude_executable", [im, ee], exe_missing),
                    ("exclude_both", [ee, em], both_missing)]
            result["cases"] = [probe(root, deb, *arm) for arm in arms]
            result["status"] = "PASS" if all(x["matched"] is not False for x in result["cases"]) else "FAIL"
    except (OSError, RuntimeError, subprocess.SubprocessError, IndexError) as exc:
        result.update(status="ERROR", error=type(exc).__name__ + ": " + str(exc))
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
