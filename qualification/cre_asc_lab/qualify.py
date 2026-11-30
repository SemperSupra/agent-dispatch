#!/usr/bin/env python3
"""Native QTest and separately executed source-known MIPS console witness."""
import hashlib
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

BASE = 0x1e000000  # Synthetic MIPS reference-board laboratory address.
MESSAGE = b"CRE\n"
PIN = "698104725efad4b29079d857dfdebbd804e34c99"


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def wait_for(predicate, proc, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        if proc.poll() is not None:
            raise RuntimeError("native process exited before witness")
        time.sleep(0.025)
    raise TimeoutError("bounded native witness unavailable")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def guest_bios(path):
    # Source-known big-endian MIPS32 fixture. It polls FSTAT once before
    # emitting each byte. The loop has no access to actual router addresses.
    words = [0x3c08be00]  # lui t0, 0xbe00 (uncached alias of synthetic BASE)
    for value in MESSAGE:
        words.extend([
            0x8d090048,  # lw t1,0x48(t0)
            0x00094e02,  # srl t1,t1,24
            0x3129003f,  # andi t1,t1,0x3f
            0x1120fffc,  # beq t1,zero, poll
            0x00000000,  # nop (delay slot)
            0x240a0000 | value,  # addiu t2,zero,value
            0xa10a0023,  # sb t2,0x23(t0)
        ])
    words.extend([0x1000ffff, 0x00000000])  # bounded host retires guest
    path.write_bytes(struct.pack(">" + "I" * len(words), *words))


def command(qemu, root, bios, serial, log):
    return [str(qemu), "-machine", "cre-asc-lab", "-cpu", "24Kf",
            "-m", "32", "-nodefaults", "-display", "none", "-monitor", "none",
            "-serial", "none", "-nic", "none", "-bios", str(bios),
            "-chardev", f"file,id=creasc,path={serial}", "-D", str(log),
            "-d", "guest_errors"]


def qtest(qemu, root):
    bios, serial, log, sock = (root / x for x in ("empty.bin", "qtest.serial", "qtest.log", "q.sock"))
    bios.write_bytes(b"\x00" * 4096)
    proc = subprocess.Popen(command(qemu, root, bios, serial, log) + [
        "-accel", "qtest", "-S", "-qtest", f"unix:{sock},server=on,wait=off"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        wait_for(sock.exists, proc)
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(5)
            client.connect(str(sock))
            f = client.makefile("rwb", buffering=0)

            def cmd(s):
                f.write((s + "\n").encode("ascii"))
                line = f.readline(512).decode("ascii").strip()
                if not line.startswith(("OK", "FAIL")):
                    raise ValueError("unexpected qtest protocol")
                return line

            def read_status():
                return cmd(f"read {BASE+0x48:#x} 4").lower() == "ok 0x01000000"

            first = read_status()
            for b in MESSAGE:
                if cmd(f"writeb {BASE+0x23:#x} {b:#x}") != "OK":
                    raise ValueError("positive write rejected")
            second = read_status()
            wait_for(lambda: serial.exists() and serial.read_bytes() == MESSAGE, proc)
            # QTest may acknowledge the transport even on a failed MMIO transaction.
            # Require actual model rejection logs AND independently unchanged output.
            cmd(f"writeb {BASE+0x20:#x} 0x58")
            cmd(f"writel {BASE+0x20:#x} 0x58585858")
            cmd(f"readl {BASE+0x40:#x}")
            third = read_status()
            f.close()
    finally:
        stop(proc)
        stderr = proc.stderr.read()
        proc.stderr.close()
    diagnostics = log.read_text(errors="replace")
    return {"initialStatus": first, "postWriteStatus": second, "afterDenialStatus": third,
            "exactSerial": serial.read_bytes() == MESSAGE,
            "deniedWrites": diagnostics.count("CRE_ASC_REFUSED_WRITE"),
            "deniedReads": diagnostics.count("CRE_ASC_REFUSED_READ"),
            "launcherRetired": proc.poll() is not None}


def tcg(qemu, root):
    bios, serial, log = (root / x for x in ("guest.bin", "guest.serial", "guest.log"))
    guest_bios(bios)
    proc = subprocess.Popen(command(qemu, root, bios, serial, log) + ["-accel", "tcg"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        wait_for(lambda: serial.exists() and serial.read_bytes() == MESSAGE, proc)
        alive = proc.poll() is None
    finally:
        stop(proc)
        proc.stderr.close()
    return {"guestSha256": sha(bios), "exactSerial": serial.read_bytes() == MESSAGE,
            "guestAliveAfterEffect": alive, "launcherRetired": proc.poll() is not None,
            "unexpectedRejections": log.read_text(errors="replace").count("CRE_ASC_REFUSED_")}


def main():
    qemu, out, source = Path(sys.argv[1]).resolve(), Path(sys.argv[2]), sys.argv[3]
    if not re.fullmatch(r"[0-9a-f]{40}", source):
        raise ValueError("source pin")
    result = {"schemaVersion": 1, "experiment": "cre-asc-tx-native/v1",
              "sourceSha": source, "upstreamQemuSha": PIN,
              "qemuSha256": sha(qemu), "qualification": "NOT_QUALIFIED",
              "scope": "PUBLIC_DRIVER_DERIVED_CONSOLE_SUBSET", "targetBoardBoot": False,
              "physicalParity": False, "mutationAuthority": "NONE"}
    try:
        with tempfile.TemporaryDirectory(prefix="asc-") as tmp:
            root = Path(tmp)
            result["qtest"] = a = qtest(qemu, root)
            result["tcg"] = b = tcg(qemu, root)
        if (all(a[k] for k in ("initialStatus", "postWriteStatus", "afterDenialStatus",
                               "exactSerial", "launcherRetired")) and
            a["deniedWrites"] == 2 and a["deniedReads"] == 1 and
            all(b[k] for k in ("exactSerial", "guestAliveAfterEffect", "launcherRetired")) and
            b["unexpectedRejections"] == 0):
            result["qualification"] = "PASS"
    except (OSError, ValueError, TimeoutError, RuntimeError, subprocess.SubprocessError) as exc:
        result["failureClass"] = type(exc).__name__
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(result["qualification"])
    return 0 if result["qualification"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
