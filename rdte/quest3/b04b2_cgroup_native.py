#!/usr/bin/env python3
"""Public-only ARM64 QEMU cgroup-v2 enforcement differential (HOS B04B2-CG1).

This does NOT exercise Meta firmware, the B03P joined kernel, Android init,
or SELinux policy. A Debian installer kernel is an independent Linux comparator.
"""
import argparse
import hashlib
import json
import pathlib
import socket
import stat
import subprocess
import time
import urllib.request

KERNEL_URL = "https://deb.debian.org/debian/dists/trixie/main/installer-arm64/current/images/netboot/debian-installer/arm64/linux"
KERNEL_SHA256 = "0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65"
MARKERS = (
    "BOOT", "CG2", "PIDS_BASE", "PIDS_LIMIT", "PIDS_INVALID",
    "CPUSET_LIMIT", "CPUSET_DENY", "MEMORY_LIMIT", "MEMORY_INVALID",
    "MEMORY_OOM", "END",
)
GUEST_C = r'''
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static int failures;
static void verdict(const char *test, int good) {
    dprintf(1, "B04B2CG:%s:%s\n", test, good ? "PASS" : "FAIL");
    if (!good) failures++;
}
static int wr(const char *p, const char *s) {
    int fd = open(p, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = write(fd, s, strlen(s));
    int e = errno;
    close(fd);
    errno = e;
    return n == (ssize_t)strlen(s) ? 0 : -1;
}
static int rd(const char *p, char *out, size_t z) {
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, z - 1);
    close(fd);
    if (n < 0) return -1;
    out[n] = 0;
    return 0;
}
static int in_group(const char *name) {
    char path[160], pid[40];
    snprintf(path, sizeof(path), "/sys/fs/cgroup/%s/cgroup.procs", name);
    snprintf(pid, sizeof(pid), "%ld", (long)getpid());
    return wr(path, pid);
}
static int exited_ok(pid_t pid) {
    int st;
    return pid > 0 && waitpid(pid, &st, 0) == pid &&
           WIFEXITED(st) && WEXITSTATUS(st) == 0;
}
static int pids_base(void) {
    pid_t pid = fork();
    if (pid == 0) {
        pid_t grand = fork();
        if (grand == 0) _exit(0);
        _exit(exited_ok(grand) ? 0 : 1);
    }
    return exited_ok(pid);
}
static int pids_limited(void) {
    const char *cg = "/sys/fs/cgroup/rdte-pids";
    if (mkdir(cg, 0755) != 0 ||
        wr("/sys/fs/cgroup/rdte-pids/pids.max", "1") != 0) return 0;
    char b[80] = {0};
    int limit = rd("/sys/fs/cgroup/rdte-pids/pids.max", b, sizeof(b)) == 0 && atoi(b) == 1;
    int invalid = wr("/sys/fs/cgroup/rdte-pids/pids.max", "not-a-limit") != 0 &&
        rd("/sys/fs/cgroup/rdte-pids/pids.max", b, sizeof(b)) == 0 && atoi(b) == 1;
    pid_t pid = fork();
    if (pid == 0) {
        if (in_group("rdte-pids") != 0) _exit(21);
        errno = 0;
        pid_t grand = fork();
        if (grand == 0) _exit(22);
        if (grand > 0) { waitpid(grand, NULL, 0); _exit(23); }
        _exit(errno == EAGAIN ? 0 : 24);
    }
    limit = limit && exited_ok(pid);
    verdict("PIDS_LIMIT", limit);
    verdict("PIDS_INVALID", invalid);
    rmdir(cg);
    return limit && invalid;
}
static int cpuset_test(void) {
    const char *cg = "/sys/fs/cgroup/rdte-cpuset";
    if (mkdir(cg, 0755) != 0 ||
        wr("/sys/fs/cgroup/rdte-cpuset/cpuset.cpus", "0") != 0) {
        verdict("CPUSET_LIMIT", 0); verdict("CPUSET_DENY", 0); return 0;
    }
    pid_t pid = fork();
    if (pid == 0) {
        if (in_group("rdte-cpuset") != 0) _exit(31);
        cpu_set_t got, only1, only0;
        CPU_ZERO(&got); CPU_ZERO(&only1); CPU_ZERO(&only0);
        CPU_SET(1, &only1); CPU_SET(0, &only0);
        int observed = sched_getaffinity(0, sizeof(got), &got) == 0 &&
            CPU_ISSET(0, &got) && !CPU_ISSET(1, &got);
        errno = 0;
        int denied = sched_setaffinity(0, sizeof(only1), &only1) < 0 && errno == EINVAL;
        int allowed = sched_setaffinity(0, sizeof(only0), &only0) == 0;
        _exit(observed && denied && allowed ? 0 : 32);
    }
    int ok = exited_ok(pid);
    verdict("CPUSET_LIMIT", ok);
    verdict("CPUSET_DENY", ok);
    rmdir(cg);
    return ok;
}
static int memory_test(void) {
    const char *cg = "/sys/fs/cgroup/rdte-memory";
    if (mkdir(cg, 0755) != 0 ||
        wr("/sys/fs/cgroup/rdte-memory/memory.max", "16777216") != 0) {
        verdict("MEMORY_LIMIT", 0); verdict("MEMORY_INVALID", 0);
        verdict("MEMORY_OOM", 0); return 0;
    }
    char b[512] = {0};
    int limit = rd("/sys/fs/cgroup/rdte-memory/memory.max", b, sizeof(b)) == 0 &&
        strtoull(b, NULL, 10) == 16777216ULL;
    int invalid = wr("/sys/fs/cgroup/rdte-memory/memory.max", "-1") != 0 &&
        rd("/sys/fs/cgroup/rdte-memory/memory.max", b, sizeof(b)) == 0 &&
        strtoull(b, NULL, 10) == 16777216ULL;
    pid_t pid = fork();
    if (pid == 0) {
        if (in_group("rdte-memory") != 0) _exit(41);
        volatile unsigned char *p = mmap(NULL, 96UL * 1024 * 1024,
            PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) _exit(42);
        for (size_t i = 0; i < 96UL * 1024 * 1024; i += 4096) p[i] = 0x5a;
        _exit(43);
    }
    int st = 0;
    int waited = pid > 0 && waitpid(pid, &st, 0) == pid;
    int killed = waited && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL;
    int events_ok = rd("/sys/fs/cgroup/rdte-memory/memory.events", b, sizeof(b)) == 0;
    long kills = -1;
    if (events_ok) {
        const char *q = strstr(b, "oom_kill ");
        if (q) kills = strtol(q + strlen("oom_kill "), NULL, 10);
    }
    verdict("MEMORY_LIMIT", limit);
    verdict("MEMORY_INVALID", invalid);
    verdict("MEMORY_OOM", killed && kills > 0);
    rmdir(cg);
    return limit && invalid && killed && kills > 0;
}
int main(void) {
    int fd = open("/dev/console", O_RDWR);
    if (fd >= 0) { dup2(fd, 0); dup2(fd, 1); dup2(fd, 2); if (fd > 2) close(fd); }
    verdict("BOOT", getpid() == 1);
    mkdir("/proc", 0755); mkdir("/sys", 0755);
    int pm = mount("proc", "/proc", "proc", 0, NULL) == 0;
    int sm = mount("sysfs", "/sys", "sysfs", 0, NULL) == 0;
    mkdir("/sys/fs/cgroup", 0755);
    int cm = mount("none", "/sys/fs/cgroup", "cgroup2", 0, NULL) == 0;
    char b[1024] = {0};
    int supported = cm && rd("/sys/fs/cgroup/cgroup.controllers", b, sizeof(b)) == 0 &&
        strstr(b, "pids") && strstr(b, "memory") && strstr(b, "cpuset");
    int enabled = supported && wr("/sys/fs/cgroup/cgroup.subtree_control",
        "+pids +memory +cpuset") == 0;
    verdict("CG2", pm && sm && supported && enabled && sysconf(_SC_NPROCESSORS_ONLN) >= 2);
    if (pm && sm && enabled) {
        verdict("PIDS_BASE", pids_base());
        pids_limited(); cpuset_test(); memory_test();
    } else {
        verdict("PIDS_BASE", 0); verdict("PIDS_LIMIT", 0); verdict("PIDS_INVALID", 0);
        verdict("CPUSET_LIMIT", 0); verdict("CPUSET_DENY", 0);
        verdict("MEMORY_LIMIT", 0); verdict("MEMORY_INVALID", 0); verdict("MEMORY_OOM", 0);
    }
    verdict("END", failures == 0);
    sync(); reboot(RB_POWER_OFF);
    for (;;) pause();
}
'''


def verify_console(log, qmp_ok, qemu_exit):
    """Strict structured terminal log admission. No SUCCESS by grep-only fragment."""
    lines = [ln.strip() for ln in log.splitlines()]
    seen = {}
    for ln in lines:
        if ln.startswith("B04B2CG:"):
            parts = ln.split(":")
            if len(parts) != 3 or parts[1] not in MARKERS or parts[2] != "PASS":
                return False
            if parts[1] in seen:
                return False
            seen[parts[1]] = 1
    return len(seen) == len(MARKERS) and qmp_ok and qemu_exit == 0


def selftest():
    log = "\n".join("B04B2CG:%s:PASS" % name for name in MARKERS) + "\n"
    assert verify_console(log, True, 0)
    cases = 0
    for name in MARKERS:
        line = "B04B2CG:%s:PASS" % name
        for bad in (log.replace(line + "\n", "", 1),
                    log + line + "\n", log.replace(line, "B04B2CG:%s:FAIL" % name, 1)):
            assert not verify_console(bad, True, 0)
            cases += 1
    for kwargs in ({"qmp_ok": False, "qemu_exit": 0},
                   {"qmp_ok": True, "qemu_exit": 1}):
        assert not verify_console(log, **kwargs)
        cases += 1
    assert not verify_console(log + "B04B2CG:UNRECOGNIZED:PASS\n", True, 0)
    cases += 1
    print(json.dumps({"mode": "offline-oracle", "valid": 1,
                      "refused_mutations": cases, "result": "PASS"}, sort_keys=True))


def cpio_entry(name, data, mode, ino, major=0, minor=0):
    vals = (ino, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor,
            len(name.encode()) + 1, 0)
    head = ("070701" + "".join("%08x" % n for n in vals)).encode()
    name_blob = name.encode() + b"\x00"
    out = head + name_blob
    out += b"\x00" * ((-len(out)) % 4)
    out += data
    out += b"\x00" * ((-len(out)) % 4)
    return out


def initramfs(exe):
    entries = [("dev", b"", stat.S_IFDIR | 0o755, 0, 0),
               ("dev/console", b"", stat.S_IFCHR | 0o600, 5, 1),
               ("dev/null", b"", stat.S_IFCHR | 0o666, 1, 3),
               ("proc", b"", stat.S_IFDIR | 0o755, 0, 0),
               ("sys", b"", stat.S_IFDIR | 0o755, 0, 0),
               ("init", exe, stat.S_IFREG | 0o755, 0, 0)]
    z = b"".join(cpio_entry(name, data, mode, n, major, minor)
                 for n, (name, data, mode, major, minor) in enumerate(entries, 1))
    z += cpio_entry("TRAILER!!!", b"", 0, 999)
    return z


def read_qmp_line(s, timeout=5):
    s.settimeout(timeout)
    z = bytearray()
    while True:
        b = s.recv(1)
        if not b:
            raise RuntimeError("QMP closed")
        if b == b"\n":
            return json.loads(z)
        z.extend(b)
        if len(z) > 1024 * 1024:
            raise RuntimeError("QMP oversized")


def qmp_request(s, command):
    s.sendall((json.dumps({"execute": command}) + "\n").encode())
    for _ in range(20):
        r = read_qmp_line(s)
        if "return" in r:
            return r
        if "error" in r:
            raise RuntimeError("QMP error: " + str(r))
    raise RuntimeError("QMP no command response")


def run(root):
    root.mkdir(parents=True, exist_ok=True)
    cfile = root / "init.c"
    cfile.write_text(GUEST_C)
    exe = root / "init"
    subprocess.run(["aarch64-linux-gnu-gcc", "-static", "-O2", "-Wall", "-Wextra", "-Werror",
                    str(cfile), "-o", str(exe)], check=True)
    image = root / "initramfs.cpio"
    image.write_bytes(initramfs(exe.read_bytes()))
    kernel = root / "linux-arm64"
    if not kernel.exists():
        with urllib.request.urlopen(KERNEL_URL, timeout=90) as r, kernel.open("wb") as w:
            while True:
                chunk = r.read(1024 * 1024)
                if not chunk:
                    break
                w.write(chunk)
    digests = {name: hashlib.sha256(path.read_bytes()).hexdigest()
               for name, path in (("kernel", kernel), ("initramfs", image), ("guest", exe))}
    if digests["kernel"] != KERNEL_SHA256:
        raise RuntimeError("FAIL CLOSED kernel digest mismatch: " + digests["kernel"])
    sockpath = root / "qmp.sock"
    serial = root / "serial.log"
    # Avoid implicit virtio/NIC/EFI-ROM dependencies that are unrelated to cgroups.
    # An explicit UART remains attached for guest console evidence.
    cmd = ["qemu-system-aarch64", "-machine", "virt", "-cpu", "cortex-a57",
           "-smp", "2", "-m", "1024", "-nodefaults", "-nic", "none",
           "-display", "none", "-no-reboot", "-monitor", "none",
           "-kernel", str(kernel), "-initrd", str(image),
           "-append", "console=ttyAMA0 rdinit=/init panic=-1 loglevel=4",
           "-qmp", "unix:%s,server=on,wait=off" % sockpath,
           "-serial", "file:%s" % serial]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    qmp_ok = False
    qmp_receipt = {}
    try:
        deadline = time.monotonic() + 150
        while not sockpath.exists() and p.poll() is None and time.monotonic() < deadline:
            time.sleep(.1)
        if not sockpath.exists():
            raise RuntimeError("QMP socket not created; see qemu stderr")
        # AF_UNIX pathname publication can precede listening (observed #1547).
        # Retry only bounded listener-readiness errors; never mask QMP protocol errors.
        s = None
        for _ in range(60):
            candidate = socket.socket(socket.AF_UNIX)
            try:
                candidate.connect(str(sockpath))
                s = candidate
                break
            except (ConnectionRefusedError, FileNotFoundError):
                candidate.close()
                if p.poll() is not None:
                    raise RuntimeError("QEMU exited before QMP listener accepted")
                time.sleep(.05)
            except Exception:
                candidate.close()
                raise
        if s is None:
            raise RuntimeError("QMP listener did not become ready")
        with s:
            greeting = read_qmp_line(s)
            qmp_request(s, "qmp_capabilities")
            running = qmp_request(s, "query-status")
            qmp_ok = "QMP" in greeting and running.get("return", {}).get("running") is True
            qmp_receipt = {"greeting": bool(greeting.get("QMP")), "status": running.get("return")}
        remaining = max(1, deadline - time.monotonic())
        stdout, stderr = p.communicate(timeout=remaining)
    except Exception as exc:
        if p.poll() is None:
            p.kill()
        stdout, stderr = p.communicate()
        (root / "qmp.json").write_text(json.dumps(qmp_receipt, sort_keys=True, indent=2))
        (root / "qemu.stderr").write_bytes(stderr)
        (root / "qemu.stdout").write_bytes(stdout)
        (root / "first-failure.json").write_text(json.dumps({
            "classification": "NOT_EXECUTED_UNCLASSIFIED",
            "error_type": type(exc).__name__, "error": str(exc),
            "qemu_exit_code": p.returncode, "sha256": digests,
            "qemu_args": cmd,
        }, indent=2, sort_keys=True))
        print("QEMU_FIRST_FAILURE: " + stderr.decode(errors="replace")[-4096:], flush=True)
        if sockpath.exists():
            sockpath.unlink()
        raise
    (root / "qmp.json").write_text(json.dumps(qmp_receipt, sort_keys=True, indent=2))
    (root / "qemu.stderr").write_bytes(stderr)
    (root / "qemu.stdout").write_bytes(stdout)
    if sockpath.exists():
        sockpath.unlink()
    log = serial.read_text(errors="replace") if serial.exists() else ""
    ok = verify_console(log, qmp_ok, p.returncode)
    receipt = {"class": "PUBLIC_SYNTHETIC_LINUX_COMPARATOR_ONLY", "test": "B04B2-CG1",
               "result": "EXECUTED_PASSED" if ok else "EXECUTED_FAILED",
               "guest_markers": {m: log.count("B04B2CG:%s:PASS" % m) for m in MARKERS},
               "qmp_negotiated_running": qmp_ok, "qemu_exit_code": p.returncode,
               "sha256": digests, "kernel_url": KERNEL_URL, "emulator": cmd[0]}
    (root / "receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2))
    print(json.dumps(receipt, sort_keys=True))
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("selftest", "run"))
    parser.add_argument("--out", default="/tmp/hos-b04b2-cg1")
    args = parser.parse_args()
    if args.mode == "selftest":
        selftest()
    else:
        run(pathlib.Path(args.out).resolve())
