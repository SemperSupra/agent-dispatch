#!/usr/bin/env python3
"""Fixed synthetic descriptor-admission experiment; never use real files."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import random
import resource
import subprocess
import tempfile
import time

C = r'''
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif
static void fail(const char *msg) { perror(msg); exit(125); }
int main(int argc, char **argv) {
    int abi = syscall(SYS_landlock_create_ruleset, NULL, 0,
                      LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 3) { fprintf(stderr, "Landlock ABI=%d errno=%d\n", abi, errno); return 77; }
    if (argc != 4) return 125;
    int inherited = atoi(argv[3]);
    const uint64_t rights = LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
    struct landlock_ruleset_attr attr = {.handled_access_fs = rights};
    int rs = syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr.handled_access_fs), 0);
    if (rs < 0) fail("ruleset");
    int allowed = open(argv[1], O_PATH | O_CLOEXEC | O_NOFOLLOW);
    if (allowed < 0) fail("allowed rule");
    struct landlock_path_beneath_attr rule = {.allowed_access=rights,.parent_fd=allowed};
    if (syscall(SYS_landlock_add_rule, rs, LANDLOCK_RULE_PATH_BENEATH, &rule, 0) < 0)
        fail("rule");
    close(allowed);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) fail("nnp");
    if (syscall(SYS_landlock_restrict_self, rs, 0) < 0) fail("restrict");
    close(rs);
    errno = 0;
    int reopened = open(argv[2], O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    int open_errno = reopened < 0 ? errno : 0;
    if (reopened >= 0) close(reopened);
    int flags = fcntl(inherited, F_GETFL);
    errno = 0;
    ssize_t n = pwrite(inherited, "X", 1, 0);
    int write_errno = n < 0 ? errno : 0;
    allowed = open(argv[1], O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (allowed < 0) fail("allowed positive");
    if (pwrite(allowed, "Y", 1, 0) != 1) fail("allowed write");
    close(allowed);
    printf("{\"abi\":%d,\"open_errno\":%d,\"descriptor_access\":%d,"
           "\"write_n\":%zd,\"write_errno\":%d}\n",
           abi, open_errno, flags < 0 ? -1 : flags & O_ACCMODE, n, write_errno);
    return 0;
}
'''

def probe_bpf():
    # Discovery only, no privileged BPF calls, no attachment or policy changes.
    paths = {
        "unprivileged_bpf_disabled": "/proc/sys/kernel/unprivileged_bpf_disabled",
        "lsm": "/sys/kernel/security/lsm",
        "perf_event_paranoid": "/proc/sys/kernel/perf_event_paranoid",
    }
    out = {"btf_present": Path("/sys/kernel/btf/vmlinux").is_file()}
    for key, path in paths.items():
        try:
            out[key] = {"value": Path(path).read_text().strip()}
        except OSError as exc:
            out[key] = {"unknown_errno": exc.errno}
    return out

def run_case(exe, root, block, arm):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        allowed, protected, sentinel = (Path(tmp) / s for s in ("allowed", "protected", "sentinel"))
        allowed.write_bytes(b"allowed")
        protected.write_bytes(b"protected")
        sentinel.write_bytes(b"sentinel")
        fd = -1
        if arm != "closed":
            fd = os.open(protected, os.O_RDONLY if arm == "readonly" else os.O_WRONLY)
        start = time.perf_counter_ns()
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        try:
            proc = subprocess.run([str(exe), str(allowed), str(protected), str(fd)],
                pass_fds=(fd,) if fd >= 0 else (), capture_output=True, text=True, timeout=5)
        finally:
            if fd >= 0:
                os.close(fd)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        elapsed = time.perf_counter_ns() - start
        row = {"block": block, "arm": arm, "exit": proc.returncode,
               "wall_ns": elapsed, "child_cpu_s": (after.ru_utime+after.ru_stime)-(before.ru_utime+before.ru_stime),
               "allowed_bytes": allowed.read_bytes().hex(),
               "protected_bytes": protected.read_bytes().hex(),
               "sentinel_bytes": sentinel.read_bytes().hex()}
        if proc.returncode != 0:
            row["error"] = proc.stderr[:300]
            row["status"] = "NOT_RUN" if proc.returncode == 77 else "FAIL"
            return row
        child = json.loads(proc.stdout)
        row["child"] = child
        expected_mutation = arm == "writable_counterexample"
        checks = {
            "new_protected_open_denied": child["open_errno"] == errno.EACCES,
            "descriptor_mode_expected": child["descriptor_access"] == {"closed":-1, "readonly":os.O_RDONLY, "writable_counterexample":os.O_WRONLY}[arm],
            "descriptor_result_expected": (child["write_n"], child["write_errno"]) ==
                ((1,0) if expected_mutation else (-1,errno.EBADF)),
            "independent_protected_bytes_expected": row["protected_bytes"] ==
                (b"Xrotected" if expected_mutation else b"protected").hex(),
            "allowed_effect": row["allowed_bytes"] == b"Yllowed".hex(),
            "sentinel_unchanged": row["sentinel_bytes"] == b"sentinel".hex(),
        }
        row["checks"] = checks
        row["status"] = "EXPECTED_COUNTEREXAMPLE" if expected_mutation and all(checks.values()) else ("PASS" if all(checks.values()) else "FAIL")
        return row

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    receipt = {"schema": "descriptor-admission-experiment/1",
               "checkout": subprocess.check_output(["git","rev-parse","HEAD"],text=True).strip(),
               "run": os.environ.get("GITHUB_RUN_ID"), "attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
               "kernel": os.uname().release, "arch": os.uname().machine,
               "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
               "bpf_discovery_only": probe_bpf(),
               "scope": "fixed synthetic files; existing-file write/truncate only; no general descriptor revocation or BPF qualification",
               "rows": []}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source, exe = root/"child.c", root/"child"
        source.write_text(C)
        subprocess.run(["cc","-std=c11","-O2","-Wall","-Wextra","-Werror",str(source),"-o",str(exe)],check=True)
        rng = random.Random(20261201)
        for block in range(3):
            arms = ["closed","readonly","writable_counterexample"]
            rng.shuffle(arms)
            for arm in arms:
                receipt["rows"].append(run_case(exe, root, block, arm))
    rows = receipt["rows"]
    valid = len(rows) == 9 and all(r["status"] == ("EXPECTED_COUNTEREXAMPLE" if r["arm"] == "writable_counterexample" else "PASS") for r in rows)
    receipt["status"] = "PASS_FIXED_EXPERIMENT" if valid else ("NOT_RUN" if all(r["status"] == "NOT_RUN" for r in rows) else "FAIL")
    args.output.write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    print(receipt["status"], "cases", len(rows), "checks", sum(sum(r.get("checks",{}).values()) for r in rows))
    return 0 if valid else 1

if __name__ == "__main__":
    raise SystemExit(main())
