#!/usr/bin/env python3
"""Native discovery-only lab. No target firmware, real NAND or network."""
import hashlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cre_asc_lab"))
import qualify as asc

BASE = 0x1e001000
EXPECTED = b"ONFI"


def crc16(data):
    crc = 0x4f4e
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ (0x8005 if crc & 0x8000 else 0)) & 0xffff
    return crc


def qtest(qemu, root):
    bios, serial, log, sock, stderr = (root / x for x in
        ("empty.bin", "qtest.serial", "qtest.log", "q.sock", "qtest.stderr"))
    bios.write_bytes(bytes(4096))
    with stderr.open("wb") as err:
        proc = subprocess.Popen(asc.command(qemu, root, bios, serial, log) + [
            "-accel", "qtest", "-S", "-qtest", f"unix:{sock},server=on,wait=off"],
            stdout=subprocess.DEVNULL, stderr=err)
        result = {}
        try:
            asc.wait_for(sock.exists, proc)
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(5)
                client.connect(str(sock))
                with client.makefile("rwb", buffering=0) as f:
                    def cmd(line):
                        f.write((line + "\n").encode("ascii"))
                        s = f.readline(512).decode("ascii").strip()
                        if not s.startswith(("OK", "FAIL")):
                            raise ValueError("protocol")
                        return s
                    def wr(offset, value):
                        if cmd(f"writeb {BASE+offset:#x} {value:#x}") != "OK":
                            raise ValueError("positive write")
                    def rd():
                        words = cmd(f"read {BASE+2:#x} 1").split()
                        if len(words) != 2 or words[0] != "OK":
                            raise ValueError("positive read")
                        return int(words[1], 16)
                    def status():
                        wr(0, 0x70)
                        return rd()
                    def signature():
                        wr(0, 0x90); wr(1, 0x20)
                        return bytes(rd() for _ in range(4))
                    def parameter():
                        wr(0, 0xec); wr(1, 0)
                        return bytes(rd() for _ in range(768))
                    wr(0, 0xff)
                    result["resetStatus"] = status() == 0x40
                    result["signature"] = signature() == EXPECTED
                    cmd(f"read {BASE+2:#x} 1")  # exhausted signature
                    page = parameter()
                    p = page[:256]
                    result["threeCopies"] = page == p*3
                    result["crcValid"] = crc16(p[:254]) == int.from_bytes(p[254:], "little")
                    result["syntheticGeometry"] = (p[:4] == EXPECTED and
                        int.from_bytes(p[80:84], "little") == 2048 and
                        int.from_bytes(p[84:86], "little") == 64 and
                        int.from_bytes(p[92:96], "little") == 64 and
                        int.from_bytes(p[96:100], "little") == 64)
                    result["pageSha256"] = hashlib.sha256(p).hexdigest()
                    cmd(f"writeb {BASE:#x} 0x80")  # program refused
                    result["failureStatus"] = status() == 0x41
                    cmd(f"writeb {BASE+2:#x} 0x11")  # data write refused
                    wr(0, 0x90)
                    cmd(f"writeb {BASE+1:#x} 0")  # no fabricated JEDEC ID
                    cmd(f"writel {BASE:#x} 0xff")  # invalid width
                    wr(0, 0xff)
                    cmd(f"read {BASE+2:#x} 1")  # idle read refused
                    wr(0, 0xff)
                    result["resetRecovery"] = status() == 0x40
                    result["immutableParameter"] = parameter() == page
        except (OSError, ValueError, RuntimeError, TimeoutError) as exc:
            result["failureClass"] = type(exc).__name__
        finally:
            asc.stop(proc)
        result["retired"] = proc.poll() is not None
    raw = log.read_text(errors="replace") if log.exists() else ""
    result["deniedWrites"] = raw.count("CRE_ONFI_REFUSED_WRITE")
    result["deniedReads"] = raw.count("CRE_ONFI_REFUSED_READ")
    result["stderrSha256"] = asc.sha(stderr)
    return result


def tcg(qemu, root):
    bios, serial, log, stderr = (root / x for x in
        ("guest.bin", "guest.serial", "guest.log", "guest.stderr"))
    # MIPS big-endian: send READID/0x20 then load four bytes from the
    # synthetic NAND aperture and forward to the previously qualified ASC.
    words = [0x3c08be00, 0x3c09be00, 0x35291000,
             0x240a0090, 0xa12a0000, 0x240a0020, 0xa12a0001]
    for _ in EXPECTED:
        words += [0x912a0002, 0xa10a0023]
    words += [0x1000ffff, 0]
    bios.write_bytes(struct.pack(">"+"I"*len(words), *words))
    result = {"guestSha256": asc.sha(bios)}
    with stderr.open("wb") as err:
        proc = subprocess.Popen(asc.command(qemu, root, bios, serial, log) + [
            "-accel", "tcg"], stdout=subprocess.DEVNULL, stderr=err)
        try:
            asc.wait_for(lambda: serial.exists() and serial.read_bytes() == EXPECTED, proc)
            result["aliveAfterEffect"] = proc.poll() is None
        except (OSError, ValueError, RuntimeError, TimeoutError) as exc:
            result["failureClass"] = type(exc).__name__
        finally:
            asc.stop(proc)
        result["retired"] = proc.poll() is not None
    result["exactSerial"] = serial.exists() and serial.read_bytes() == EXPECTED
    raw = log.read_text(errors="replace") if log.exists() else ""
    result["unexpectedRejections"] = raw.count("CRE_ONFI_REFUSED_") + raw.count("CRE_ASC_REFUSED_")
    result["stderrSha256"] = asc.sha(stderr)
    return result


def main():
    qemu, out, source = Path(sys.argv[1]).resolve(), Path(sys.argv[2]), sys.argv[3]
    result = {"schemaVersion": 1, "experiment": "cre-onfi-discovery/v1",
              "sourceSha": source, "upstreamQemuSha": asc.PIN,
              "qemuSha256": asc.sha(qemu), "scope": "SYNTHETIC_DISCOVERY_SUBSET",
              "targetBoardBoot": False, "physicalParity": False,
              "persistentStorage": False, "mutationAuthority": "NONE",
              "qualification": "NOT_QUALIFIED"}
    with tempfile.TemporaryDirectory(prefix="onfi-") as work:
        a = result["qtest"] = qtest(qemu, Path(work))
        b = result["tcg"] = tcg(qemu, Path(work))
    if (all(a.get(k) is True for k in ("resetStatus", "signature", "threeCopies",
         "crcValid", "syntheticGeometry", "failureStatus", "resetRecovery",
         "immutableParameter", "retired")) and a["deniedWrites"] == 4 and
        a["deniedReads"] == 2 and all(b.get(k) is True for k in (
        "aliveAfterEffect", "retired", "exactSerial")) and b["unexpectedRejections"] == 0):
        result["qualification"] = "PASS"
    out.write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")
    print(result["qualification"])
    return 0 if result["qualification"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
