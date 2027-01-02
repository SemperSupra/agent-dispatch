#!/usr/bin/env python3
"""B04B2-SEL1: public synthetic ARM64 SELinux loaded-policy/effect diagnostic.

Public comparator ONLY: upstream Linux mdp/checkpolicy, Debian ARM64 kernel,
synthetic policy and /init on QEMU virt. Not stock Meta/Horizon/Quest firmware,
nor original B03P joined Image, Android sepolicy, production security or HIL.

Historical source, first failures and evidence are intentionally retained.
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

LINUX_SHA = "adc218676eef25575469234709c2d87185ca223a"  # upstream Linux v6.12
UPSTREAM = "https://raw.githubusercontent.com/torvalds/linux/" + LINUX_SHA + "/"
DONORS = {
    "mdp.c": "scripts/selinux/mdp/mdp.c",
    "classmap.h": "security/selinux/include/classmap.h",
    "initial_sid_to_string.h": "security/selinux/include/initial_sid_to_string.h",
    "policycap_names.h": "security/selinux/include/policycap_names.h",
    "policycap.h": "security/selinux/include/policycap.h",
}
DONOR_SHA256 = {
    "scripts/selinux/mdp/mdp.c": "a1715c7ecb5eb9bf3150adad03521d2d4039243f80bb03c751a985a8cd5c4274",
    "security/selinux/include/classmap.h": "e150546ef575faea24f4c3f97e611e5e4ebb8ba954de8b281aa6b955e32991f5",
    "security/selinux/include/initial_sid_to_string.h": "162ef7ffa773cd3cfbba9e11503aecb6242dd4284744087b686bd5e5f8ba3f25",
    "security/selinux/include/policycap_names.h": "8190c0ea91d1337980d2965e7ef97a63353be2e9ad559b2337d37ba58d173461",
    "security/selinux/include/policycap.h": "6ad014832d0f54052ca6d48e3e5dba184f00058f5622649301a13117234dd71d",
}
# These are source-exact GPL donors retained in this public fixture branch.
KERNEL_URL = "https://deb.debian.org/debian/dists/trixie/main/installer-arm64/current/images/netboot/debian-installer/arm64/linux"
KERNEL_SHA = "0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65"
MARKERS = (
    "BOOT", "PROC", "SELINUXFS", "BASELINE", "POLICY_LOAD",
    "POLICY_LABEL", "PERMISSIVE", "ENFORCING",
    "ALLOW", "DENY", "ROLLBACK", "END",
)

GUEST_C = r'''
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

static int failures;
static void check(const char *id, int ok) {
    dprintf(1, "B04B2SEL:%s:%s\n", id, ok ? "PASS" : "FAIL");
    if (!ok) failures++;
}
static int read_some(const char *path) {
    char buf[4096];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    return n > 0;
}
static int write_all(const char *path, const char *value) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    size_t sz = strlen(value);
    ssize_t n = write(fd, value, sz);
    int saved = errno;
    close(fd);
    errno = saved;
    return n == (ssize_t)sz;
}
static int load_policy(void) {
    static unsigned char payload[4 * 1024 * 1024];
    int fd = open("/policy.bin", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    size_t size = 0;
    while (size < sizeof(payload)) {
        ssize_t n = read(fd, payload + size, sizeof(payload) - size);
        if (n < 0) { close(fd); return 0; }
        if (n == 0) break;
        size += (size_t)n;
    }
    close(fd);
    if (size == 0 || size == sizeof(payload)) return 0;
    fd = open("/sys/fs/selinux/load", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t written = write(fd, payload, size);
    int saved = errno;
    close(fd);
    errno = saved;
    return written == (ssize_t)size;
}
static int expected_label(void) {
    char buf[512] = {0};
    ssize_t n = getxattr("/proc/version", "security.selinux", buf, sizeof(buf) - 1);
    if (n <= 0 || n >= (ssize_t)sizeof(buf)) return 0;
    buf[n] = 0;
    dprintf(1, "B04B2SEL:LABEL:%s\n", buf);
    return strstr(buf, ":probe_denied_t") != NULL;
}
static int read_denied(void) {
    char buf[128];
    int fd = open("/proc/version", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        /* SELinux file_open hook may deny O_RDONLY before read(2).
         * Exact EACCES is an enforced effect, distinct from ENOENT etc. */
        int saved = errno;
        dprintf(1, "B04B2SEL:DENY_ERRNO:open:%d\n", saved);
        return saved == EACCES;
    }
    errno = 0;
    ssize_t n = read(fd, buf, sizeof(buf));
    int saved = errno;
    close(fd);
    dprintf(1, "B04B2SEL:DENY_ERRNO:read:%d\n", saved);
    return n == -1 && saved == EACCES;
}
int main(void) {
    int fd = open("/dev/console", O_RDWR);
    if (fd >= 0) {
        dup2(fd, 0); dup2(fd, 1); dup2(fd, 2);
        if (fd > 2) close(fd);
    }
    check("BOOT", getpid() == 1);
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    int proc_ok = mount("proc", "/proc", "proc", 0, NULL) == 0;
    check("PROC", proc_ok);
    int sys_ok = mount("sysfs", "/sys", "sysfs", 0, NULL) == 0;
    mkdir("/sys/fs/selinux", 0755);
    int sel_ok = sys_ok &&
        mount("selinuxfs", "/sys/fs/selinux", "selinuxfs", 0, NULL) == 0;
    check("SELINUXFS", sel_ok);
    int baseline = proc_ok && read_some("/proc/version");
    check("BASELINE", baseline);
    int loaded = sel_ok && load_policy();
    check("POLICY_LOAD", loaded);
    int label = loaded && expected_label();
    check("POLICY_LABEL", label);
    /* One actual policy, same file: permissive read -> enforced deny -> rollback. */
    int permissive = loaded && write_all("/sys/fs/selinux/enforce", "0") &&
        read_some("/proc/version");
    check("PERMISSIVE", permissive);
    int enforcing = loaded && write_all("/sys/fs/selinux/enforce", "1");
    char mode[8] = {0};
    if (enforcing) {
        int f = open("/sys/fs/selinux/enforce", O_RDONLY);
        if (f >= 0) {
            ssize_t n = read(f, mode, sizeof(mode) - 1);
            close(f);
            enforcing = n > 0 && mode[0] == '1';
        } else enforcing = 0;
    }
    check("ENFORCING", enforcing);
    check("ALLOW", enforcing && read_some("/proc/cpuinfo"));
    check("DENY", enforcing && label && read_denied());
    int rollback = loaded && write_all("/sys/fs/selinux/enforce", "0") &&
        read_some("/proc/version");
    check("ROLLBACK", rollback);
    check("END", failures == 0);
    sync();
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
'''


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def exact_download(url, out, expected=None):
    if not out.exists():
        with urllib.request.urlopen(url, timeout=90) as r, out.open("wb") as w:
            while True:
                b = r.read(1024 * 1024)
                if not b:
                    break
                w.write(b)
    value = digest(out)
    if expected is not None and value != expected:
        raise RuntimeError("FAIL CLOSED digest mismatch for " + str(out) + ": " + value)
    return value


def generate_policy(root):
    root.mkdir(parents=True, exist_ok=True)
    src = root / "linux-mdp-v6.12"
    src.mkdir(exist_ok=True)
    donor_hashes = {}
    for filename, relative in DONORS.items():
        # Deterministic local public donor; never re-fetch rate-limited GitHub
        # on R0. Original source contents + SPDX preserved in the same commit.
        donor = pathlib.Path(__file__).parent / "upstream" / "linux-v6.12" / filename
        if not donor.is_file():
            raise RuntimeError("pinned public upstream donor not staged: " + filename)
        dest = src / filename
        dest.write_bytes(donor.read_bytes())
        observed = digest(dest)
        if observed != DONOR_SHA256[relative]:
            raise RuntimeError("pinned public donor SHA256 mismatch: " + relative)
        donor_hashes[relative] = observed
    inc = src / "linux"
    inc.mkdir(exist_ok=True)
    # This is an explicit tiny synthetic Kconfig projection, never a target config.
    (inc / "kconfig.h").write_text(
        "#define CONFIG_PROC_FS 1\n#define CONFIG_SECURITY_SELINUX 1\n"
        "#define CONFIG_SYSFS 1\n#define CONFIG_TMPFS 1\n"
        "#define CONFIG_DEVTMPFS 1\n"
    )
    # Preserve upstream v6.12 mdp.c byte-for-byte; its known signedness
    # loop diagnostic is a host compiler warning, not a policy correctness gate.
    subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-Wno-error=sign-compare",
                    "-I", str(src), str(src / "mdp.c"), "-o", str(root / "mdp")],
                   check=True)
    policy_txt = root / "policy.conf"
    subprocess.run([str(root / "mdp"), str(policy_txt), str(root / "file_contexts")],
                   check=True)
    s = policy_txt.read_text()
    old = "type base_t;\n"
    if s.count(old) != 1:
        raise RuntimeError("upstream mdp synthetic baseline changed")
    s = s.replace(old, old + "type probe_denied_t;\n")
    old2 = "user user_u roles { base_r }"
    if s.count(old2) != 1:
        raise RuntimeError("upstream mdp user placement changed")
    s = s.replace(old2, "allow base_t probe_denied_t:file { open getattr };\n" + old2)
    if s.count("genfscon proc / user_u:object_r:base_t") != 1:
        raise RuntimeError("procfs default mapping absent")
    # Specific procfs target label, all other procfs files use original base_t.
    s += "\ngenfscon proc /version user_u:object_r:probe_denied_t\n"
    # Upstream Linux v6.12 knows this newer policycap, but public Ubuntu
    # checkpolicy 3.5 reports it unsupported (original first failure retained).
    # Remove ONLY that capability from the synthetic generated policy, not the
    # pinned mdp/header input. Never silently omit arbitrary capabilities.
    unsupported = "policycap userspace_initial_context;\n"
    if s.count(unsupported) != 1:
        raise RuntimeError("expected exact checkpolicy compatibility delta absent")
    s = s.replace(unsupported, "")
    policy_txt.write_text(s)
    target = root / "policy.bin"
    subprocess.run(["checkpolicy", "-U", "deny", "-c", "33",
                    "-o", str(target), str(policy_txt)], check=True)
    if target.stat().st_size < 1024 or target.stat().st_size > 4 * 1024 * 1024:
        raise RuntimeError("synthetic binary policy size invalid")
    record = {
        "linux_mdp_source_commit": LINUX_SHA,
        "public_donors_sha256": donor_hashes,
        "synthetic_policy_sha256": digest(target),
        "synthetic_policy_size": target.stat().st_size,
        "synthetic_policy_class": "public synthetic, no original Horizon/Android policy",
    }
    (root / "policy-build.json").write_text(json.dumps(record, sort_keys=True, indent=2))
    print("B04B2SEL_HOST_POLICY:" + json.dumps(record, sort_keys=True), flush=True)
    return target


def newc_entry(name, data, mode, ino, major=0, minor=0):
    fields = (ino, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor,
              len(name.encode()) + 1, 0)
    head = ("070701" + "".join("%08x" % v for v in fields)).encode()
    z = head + name.encode() + b"\x00"
    z += b"\x00" * ((-len(z)) % 4)
    z += data
    z += b"\x00" * ((-len(z)) % 4)
    return z


def build_initramfs(exe, policy):
    content = [
        ("dev", b"", stat.S_IFDIR | 0o755, 0, 0),
        ("dev/console", b"", stat.S_IFCHR | 0o600, 5, 1),
        ("dev/null", b"", stat.S_IFCHR | 0o666, 1, 3),
        ("proc", b"", stat.S_IFDIR | 0o755, 0, 0),
        ("sys", b"", stat.S_IFDIR | 0o755, 0, 0),
        ("sys/fs", b"", stat.S_IFDIR | 0o755, 0, 0),
        ("sys/fs/selinux", b"", stat.S_IFDIR | 0o755, 0, 0),
        ("init", exe, stat.S_IFREG | 0o755, 0, 0),
        ("policy.bin", policy, stat.S_IFREG | 0o600, 0, 0),
    ]
    b = b"".join(newc_entry(n, data, mode, i, maj, mi)
                 for i, (n, data, mode, maj, mi) in enumerate(content, 1))
    return b + newc_entry("TRAILER!!!", b"", 0, 999)


def verify(log, qmp_ok, qemu_exit):
    markers = []
    for line in log.splitlines():
        if line.startswith("B04B2SEL:"):
            pieces = line.strip().split(":")
            if len(pieces) == 3 and pieces[1] in MARKERS:
                if pieces[2] != "PASS":
                    return False
                markers.append(pieces[1])
            elif len(pieces) > 1 and pieces[1] not in ("LABEL", "DENY_ERRNO"):
                return False
    return tuple(markers) == MARKERS and qmp_ok and qemu_exit == 0


def selftest():
    good = "\n".join("B04B2SEL:%s:PASS" % m for m in MARKERS) + "\n"
    assert verify(good, True, 0)
    cases = 0
    for m in MARKERS:
        line = "B04B2SEL:%s:PASS" % m
        for mutated in (good.replace(line + "\n", "", 1),
                        good.replace(line, "B04B2SEL:%s:FAIL" % m, 1),
                        good + line + "\n"):
            assert not verify(mutated, True, 0)
            cases += 1
    for qmp, exitcode in ((False, 0), (True, 1)):
        assert not verify(good, qmp, exitcode)
        cases += 1
    assert not verify(good + "B04B2SEL:FORGED:PASS\n", True, 0)
    cases += 1
    print(json.dumps({"mode": "offline-oracle", "valid": 1,
                      "mutations_refused": cases, "result": "PASS"}, sort_keys=True))


def qmp_line(s):
    buf = bytearray()
    s.settimeout(8)
    while True:
        b = s.recv(1)
        if not b:
            raise RuntimeError("QMP EOF")
        if b == b"\n":
            return json.loads(buf)
        buf.extend(b)
        if len(buf) > 1024 * 1024:
            raise RuntimeError("QMP oversized")


def qmp(s, name):
    s.sendall((json.dumps({"execute": name}) + "\n").encode())
    for _ in range(32):
        r = qmp_line(s)
        if "error" in r:
            raise RuntimeError("QMP error: " + json.dumps(r))
        if "return" in r:
            return r["return"]
    raise RuntimeError("QMP missing correlated response")


def native(root):
    root.mkdir(parents=True, exist_ok=True)
    policy = generate_policy(root)
    c = root / "init.c"
    c.write_text(GUEST_C)
    exe = root / "init"
    subprocess.run(["aarch64-linux-gnu-gcc", "-static", "-O2", "-Wall", "-Wextra",
                    "-Werror", str(c), "-o", str(exe)], check=True)
    image = root / "initramfs.cpio"
    image.write_bytes(build_initramfs(exe.read_bytes(), policy.read_bytes()))
    kernel = root / "linux-arm64"
    exact_download(KERNEL_URL, kernel, expected=KERNEL_SHA)
    hashes = {k: digest(v) for k, v in (("mdp_policy", policy), ("guest_init", exe),
                                          ("initramfs", image), ("kernel", kernel))}
    sockpath = root / "qmp.sock"
    serial = root / "serial.log"
    cmd = ["qemu-system-aarch64", "-machine", "virt", "-cpu", "cortex-a57",
           "-smp", "2", "-m", "1024", "-nodefaults", "-nic", "none",
           "-display", "none", "-no-reboot", "-monitor", "none",
           "-kernel", str(kernel), "-initrd", str(image),
           "-append", "console=ttyAMA0 rdinit=/init loglevel=4 security=selinux selinux=1 enforcing=0 lsm=selinux",
           "-qmp", "unix:%s,server=on,wait=off" % sockpath,
           "-serial", "file:%s" % serial]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    qmp_ok = False
    qmp_record = {}
    try:
        until = time.monotonic() + 180
        while not sockpath.exists() and p.poll() is None and time.monotonic() < until:
            time.sleep(.05)
        if not sockpath.exists():
            raise RuntimeError("QMP socket absent: QEMU may have exited early")
        conn = None
        for _ in range(80):
            z = socket.socket(socket.AF_UNIX)
            try:
                z.connect(str(sockpath))
                conn = z
                break
            except (ConnectionRefusedError, FileNotFoundError):
                z.close()
                if p.poll() is not None:
                    raise RuntimeError("QEMU exited before QMP listener accepted")
                time.sleep(.05)
            except Exception:
                z.close()
                raise
        if conn is None:
            raise RuntimeError("QMP listener did not become ready")
        with conn:
            greeting = qmp_line(conn)
            capabilities = qmp(conn, "qmp_capabilities")
            status = qmp(conn, "query-status")
            qmp_ok = "QMP" in greeting and isinstance(capabilities, dict) and status.get("running") is True
            qmp_record = {"greeting": greeting.get("QMP"), "capabilities": capabilities, "status": status}
        stdout, stderr = p.communicate(timeout=max(1, until - time.monotonic()))
    except Exception as exc:
        if p.poll() is None:
            p.kill()
        stdout, stderr = p.communicate()
        (root / "first-failure.json").write_text(json.dumps({
            "error_type": type(exc).__name__, "error": str(exc),
            "classification": "NOT_EXECUTED_UNCLASSIFIED",
            "qemu_exit": p.returncode, "sha256": hashes, "argv": cmd,
        }, indent=2, sort_keys=True))
        (root / "qemu.stderr").write_bytes(stderr)
        (root / "qemu.stdout").write_bytes(stdout)
        print("B04B2SEL_QEMU_FIRST_FAILURE:" + stderr.decode(errors="replace")[-4096:], flush=True)
        if sockpath.exists():
            sockpath.unlink()
        raise
    (root / "qemu.stderr").write_bytes(stderr)
    (root / "qemu.stdout").write_bytes(stdout)
    (root / "qmp.json").write_text(json.dumps(qmp_record, indent=2, sort_keys=True))
    if sockpath.exists():
        sockpath.unlink()
    log = serial.read_text(errors="replace") if serial.exists() else ""
    good = verify(log, qmp_ok, p.returncode)
    receipt = {"test": "B04B2-SEL1", "scope": "PUBLIC_SYNTHETIC_LINUX_ONLY",
               "result": "EXECUTED_PASSED" if good else "EXECUTED_FAILED",
               "qmp_running": qmp_ok, "qemu_exit": p.returncode,
               "markers": {m: log.count("B04B2SEL:%s:PASS" % m) for m in MARKERS},
               "sha256": hashes, "upstream_linux_mdp": LINUX_SHA}
    (root / "receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2))
    print(json.dumps(receipt, sort_keys=True), flush=True)
    if not good:
        print("B04B2SEL_GUEST_FAILURE_TAIL:\n" + log[-12000:], flush=True)
        raise SystemExit(1)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=("selftest", "policy", "native"))
    ap.add_argument("--out", default="out/quest3-b04b2-sel1")
    args = ap.parse_args()
    if args.mode == "selftest":
        selftest()
    elif args.mode == "policy":
        generate_policy(pathlib.Path(args.out).resolve())
    else:
        native(pathlib.Path(args.out).resolve())
