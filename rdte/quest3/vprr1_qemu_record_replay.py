#!/usr/bin/env python3
"""VP-RR1: bounded public-only QEMU ARM64 whole-system execution record/replay.

This is a deterministic synthetic witness, not a Meta/Quest/Horizon image,
Ghidra Trace-RMI, a hostile-target containment boundary or cycle-accurate HIL.
"""
import argparse
import hashlib
import json
import pathlib
import re
import socket
import stat
import subprocess
import time
import urllib.request

KERNEL_URL = "https://deb.debian.org/debian/dists/trixie/main/installer-arm64/current/images/netboot/debian-installer/arm64/linux"
KERNEL_SHA = "0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65"
SOURCE_SEED = 0xDEADBEEF12345678
MULT = 0x100000001B3
MASK = (1 << 64) - 1
ITER = 8192
MARKERS = ("VP_RR1:BOOT:PASS", "VP_RR1:STATE:", "VP_RR1:END:PASS")
MAX_LOG = 64 * 1024 * 1024

GUEST_C = r'''
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/reboot.h>
#include <unistd.h>
int main(void) {
    int fd = open("/dev/console", O_RDWR);
    if (fd >= 0) {
        dup2(fd, 0); dup2(fd, 1); dup2(fd, 2);
        if (fd > 2) close(fd);
    }
    puts("VP_RR1:BOOT:PASS");
    uint64_t state = UINT64_C(0xdeadbeef12345678);
    for (unsigned i = 0; i < 8192; i++) {
        state = (state ^ (uint64_t)i) * UINT64_C(0x100000001b3);
    }
    printf("VP_RR1:STATE:%016llx\n", (unsigned long long)state);
    puts("VP_RR1:END:PASS");
    fflush(stdout);
    sync();
    reboot(RB_POWER_OFF);
    for (;;) pause();
}
'''


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def expected_state():
    value = SOURCE_SEED
    for i in range(ITER):
        value = ((value ^ i) * MULT) & MASK
    return value


def newc_entry(name, payload, mode, ino, major=0, minor=0):
    fields = (ino, mode, 0, 0, 1, 0, len(payload), 0, 0, major, minor,
              len(name.encode()) + 1, 0)
    head = ("070701" + "".join("%08x" % v for v in fields)).encode()
    out = head + name.encode() + b"\x00"
    out += b"\x00" * ((-len(out)) % 4)
    out += payload
    out += b"\x00" * ((-len(out)) % 4)
    return out


def make_initramfs(exe):
    entries = [
        ("dev", b"", stat.S_IFDIR | 0o755, 0, 0),
        ("dev/console", b"", stat.S_IFCHR | 0o600, 5, 1),
        ("dev/null", b"", stat.S_IFCHR | 0o666, 1, 3),
        ("init", exe, stat.S_IFREG | 0o755, 0, 0),
    ]
    content = b"".join(newc_entry(n, p, m, i, major, minor)
                       for i, (n, p, m, major, minor) in enumerate(entries, 1))
    return content + newc_entry("TRAILER!!!", b"", 0, 999)


def validate_markers(serial):
    expected = ["VP_RR1:BOOT:PASS",
                "VP_RR1:STATE:%016x" % expected_state(),
                "VP_RR1:END:PASS"]
    found = [line.strip() for line in serial.splitlines()
             if "VP_RR1:" in line]
    return found == expected


def validate_receipt(log_record, log_replay, receipt, rr_path=None):
    # Raw UTF-8/ASCII serial bytes, including CRLF, must be identical.
    # Ghidra/CRE evidence must not silently normalize producer bytes.
    if log_record != log_replay:
        return False
    if not validate_markers(log_record) or not validate_markers(log_replay):
        return False
    if receipt.get("scope") != "PUBLIC_SYNTHETIC_ARM64_RR":
        return False
    data = receipt.get("passes", {})
    if set(data) != {"record", "replay"}:
        return False
    for key in ("record", "replay"):
        item = data.get(key, {})
        if item.get("qemu_exit") != 0:
            return False
        if not item.get("qmp_greeting") or not item.get("qmp_paused"):
            return False
        if not item.get("qmp_resumed") or not item.get("qmp_query_replay"):
            return False
        if item.get("rr_mode") not in ({"record"} if key == "record" else {"play", "replay"}):
            return False
    digests = receipt.get("sha256", {})
    if not isinstance(digests.get("kernel"), str) or digests["kernel"] != KERNEL_SHA:
        return False
    if not isinstance(digests.get("record_serial"), str) or (
            hashlib.sha256(log_record.encode()).hexdigest() != digests["record_serial"]):
        return False
    if not isinstance(digests.get("replay_serial"), str) or (
            hashlib.sha256(log_replay.encode()).hexdigest() != digests["replay_serial"]):
        return False
    if not re.fullmatch(r"[a-f0-9]{64}", digests.get("rrfile", "")):
        return False
    if rr_path is not None and (not rr_path.is_file() or sha(rr_path) != digests["rrfile"]):
        return False
    return True


def selftest():
    import tempfile
    with tempfile.TemporaryDirectory(prefix="vprr1-oracle-") as td:
        rr_path = pathlib.Path(td) / "record.rr"
        rr_path.write_bytes(b"rr-source-known")
        marker = "\n".join(("VP_RR1:BOOT:PASS",
                            "VP_RR1:STATE:%016x" % expected_state(),
                            "VP_RR1:END:PASS")) + "\n"
        hashes = {"kernel": KERNEL_SHA,
                  "rrfile": sha(rr_path),
                  "record_serial": hashlib.sha256(marker.encode()).hexdigest(),
                  "replay_serial": hashlib.sha256(marker.encode()).hexdigest()}
        base = {"scope": "PUBLIC_SYNTHETIC_ARM64_RR", "sha256": hashes,
                "passes": {
                    "record": {"qemu_exit": 0, "qmp_greeting": True,
                               "qmp_paused": True, "qmp_resumed": True,
                               "qmp_query_replay": True, "rr_mode": "record"},
                    "replay": {"qemu_exit": 0, "qmp_greeting": True,
                               "qmp_paused": True, "qmp_resumed": True,
                               "qmp_query_replay": True, "rr_mode": "play"}}}
        def accepts(r, rp=rr_path):
            return validate_receipt(marker, marker, r, rp)
        assert accepts(base)
        cases = 0
        for part in ("BOOT", "STATE", "END"):
            for bad in (marker.replace("VP_RR1:" + part, "VP_RR1:CORRUPT", 1),
                        marker + marker.splitlines()[0] + "\n"):
                assert not validate_receipt(bad, marker, base, rr_path)
                cases += 1
        for side in ("record", "replay"):
            for k, v in (("qemu_exit", 1), ("qmp_greeting", False),
                         ("qmp_paused", False), ("qmp_resumed", False),
                         ("qmp_query_replay", False), ("rr_mode", "none")):
                changed = json.loads(json.dumps(base))
                changed["passes"][side][k] = v
                assert not accepts(changed)
                cases += 1
        for k in ("kernel", "record_serial", "replay_serial", "rrfile"):
            changed = json.loads(json.dumps(base))
            changed["sha256"][k] = "f" * 64
            assert not accepts(changed)
            cases += 1
        rr_path.write_bytes(b"record-corrupt")
        assert not accepts(base)
        cases += 1
        rr_path.write_bytes(b"rr-source-known")
        assert not validate_receipt(marker, marker[:-1], base, rr_path)
        cases += 1
        assert not validate_receipt(marker, "noise\n" + marker, base, rr_path)
        cases += 1
        assert not validate_receipt(marker, marker, {"scope": "PUBLIC_SYNTHETIC_ARM64_RR"}, rr_path)
        cases += 1
        print(json.dumps({"test": "VP-RR1", "result": "PASS",
                          "positive": 1, "negative_refusals": cases,
                          "expected_state": "%016x" % expected_state()},
                         sort_keys=True))

def recv_json_line(s):
    buf = bytearray()
    s.settimeout(8)
    while True:
        b = s.recv(1)
        if not b:
            raise RuntimeError("QMP socket closed without reply")
        if b == b"\n":
            return json.loads(buf)
        buf.extend(b)
        if len(buf) > 1024 * 1024:
            raise RuntimeError("QMP reply oversize")


def request(s, command, ident, history):
    sent = {"execute": command, "id": ident}
    s.sendall((json.dumps(sent) + "\n").encode())
    for _ in range(32):
        response = recv_json_line(s)
        history.append({"request": sent, "reply": response})
        if "event" in response:
            continue
        if response.get("id") != ident or "error" in response or "return" not in response:
            raise RuntimeError("QMP unexpected response " + str(response))
        return response["return"]
    raise RuntimeError("QMP exceeded response bound")


def launch(root, label, cmd, timeout=160):
    out = root / label
    out.mkdir(parents=True, exist_ok=True)
    qmp_sock = out / "qmp.sock"
    uart = out / "serial.log"
    cmd += ["-qmp", "unix:%s,server=on,wait=off" % qmp_sock,
            "-serial", "file:%s" % uart]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    history, info = [], {}
    try:
        until = time.monotonic() + timeout
        while not qmp_sock.exists() and proc.poll() is None and time.monotonic() < until:
            time.sleep(.025)
        if not qmp_sock.exists():
            raise RuntimeError("QEMU never opened QMP")
        connected = None
        for _ in range(120):
            s = socket.socket(socket.AF_UNIX)
            try:
                s.connect(str(qmp_sock))
                connected = s
                break
            except (ConnectionRefusedError, FileNotFoundError):
                s.close()
                if proc.poll() is not None:
                    raise RuntimeError("QEMU exited before QMP listener ready")
                time.sleep(.025)
        if connected is None:
            raise RuntimeError("QMP timeout")
        with connected as s:
            greeting = recv_json_line(s)
            info["qmp_greeting"] = "QMP" in greeting
            request(s, "qmp_capabilities", "caps", history)
            status = request(s, "query-status", "paused", history)
            info["qmp_paused"] = status.get("running") is False
            rr_state = request(s, "query-replay", "rr", history)
            info["qmp_query_replay"] = isinstance(rr_state, dict) and "mode" in rr_state
            info["rr_mode"] = rr_state.get("mode") if isinstance(rr_state, dict) else None
            request(s, "cont", "resume", history)
            info["qmp_resumed"] = True
        stdout, stderr = proc.communicate(timeout=max(1, until - time.monotonic()))
    except Exception as exc:
        if proc.poll() is None:
            proc.kill()
        stdout, stderr = proc.communicate()
        (out / "first_failure.json").write_text(json.dumps({
            "exception_type": type(exc).__name__, "error": str(exc),
            "classification": "NOT_EXECUTED_UNCLASSIFIED",
            "qemu_exit": proc.returncode, "qmp_history": history,
        }, indent=2, sort_keys=True))
        (out / "stderr.log").write_bytes(stderr)
        (out / "stdout.log").write_bytes(stdout)
        raise
    finally:
        if qmp_sock.exists():
            qmp_sock.unlink()
    (out / "stderr.log").write_bytes(stderr)
    (out / "stdout.log").write_bytes(stdout)
    (out / "qmp.json").write_text(json.dumps(history, indent=2, sort_keys=True))
    info["qemu_exit"] = proc.returncode
    info["serial_valid"] = (uart.exists() and uart.stat().st_size <= MAX_LOG and
                            validate_markers(uart.read_text(errors="replace")))
    return info


def native(root):
    root.mkdir(parents=True, exist_ok=True)
    c = root / "init.c"
    c.write_text(GUEST_C)
    exe = root / "init"
    subprocess.run(["aarch64-linux-gnu-gcc", "-static", "-O2",
                    "-Wall", "-Wextra", "-Werror", str(c), "-o", str(exe)], check=True)
    image = root / "initramfs.cpio"
    image.write_bytes(make_initramfs(exe.read_bytes()))
    kernel = root / "linux-arm64"
    if not kernel.exists():
        with urllib.request.urlopen(KERNEL_URL, timeout=90) as r, kernel.open("wb") as w:
            while True:
                data = r.read(1024 * 1024)
                if not data:
                    break
                w.write(data)
    if sha(kernel) != KERNEL_SHA:
        raise RuntimeError("FAIL CLOSED kernel digest")
    rrfile = root / "execution.rr"
    base = ["qemu-system-aarch64", "-machine", "virt", "-cpu", "cortex-a57",
            "-smp", "1", "-m", "512", "-nodefaults", "-nic", "none",
            "-display", "none", "-monitor", "none", "-no-reboot", "-S",
            "-kernel", str(kernel), "-initrd", str(image),
            "-append", "console=ttyAMA0 rdinit=/init loglevel=0"]
    passes = {}
    for mode in ("record", "replay"):
        cmd = base + ["-icount", "shift=auto,rr=%s,rrfile=%s" % (mode, rrfile)]
        passes[mode] = launch(root, mode, cmd)
        if passes[mode]["qemu_exit"] != 0 or not passes[mode]["serial_valid"]:
            raise RuntimeError("QEMU %s guest control failed: %s" % (mode, passes[mode]))
        if mode == "record":
            if not rrfile.is_file() or not (32 <= rrfile.stat().st_size <= MAX_LOG):
                raise RuntimeError("QEMU record log not created/size invalid")
            original_record_sha = sha(rrfile)
    if sha(rrfile) != original_record_sha:
        raise RuntimeError("replay mutated original record")
    # read_text() applies universal-newline conversion and destroyed raw hash
    # identity in first accepted-scope QEMU run; read original bytes instead.
    record = (root / "record/serial.log").read_bytes().decode("ascii")
    replay = (root / "replay/serial.log").read_bytes().decode("ascii")
    inputs = {"kernel": sha(kernel), "guest_elf": sha(exe),
              "initramfs": sha(image), "rrfile": sha(rrfile),
              "record_serial": hashlib.sha256(record.encode()).hexdigest(),
              "replay_serial": hashlib.sha256(replay.encode()).hexdigest()}
    receipt = {"test": "VP-RR1", "scope": "PUBLIC_SYNTHETIC_ARM64_RR",
               "sha256": inputs, "passes": passes,
               "rr_size": rrfile.stat().st_size,
               "result": "PENDING_VALIDATION"}
    good = validate_receipt(record, replay, receipt, rrfile)
    receipt["result"] = "EXECUTED_PASSED" if good else "EXECUTED_FAILED"
    (root / "receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2))
    print(json.dumps(receipt, sort_keys=True), flush=True)
    if not good:
        raise SystemExit(1)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("selftest", "native"))
    p.add_argument("--out", default="out/quest3-vprr1")
    args = p.parse_args()
    if args.mode == "selftest":
        selftest()
    else:
        native(pathlib.Path(args.out).resolve())
