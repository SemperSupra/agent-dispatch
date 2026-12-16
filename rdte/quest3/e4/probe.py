#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded QEMU-only IRQ experiment. Retain the raw witnesses before judging."""
import contextlib
import hashlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

OUT = Path("out").resolve()
QEMU = Path("emulator/qemu-system-aarch64").resolve()
MAPS = {"stock": (0x08000000, 0x080A0000), "mapped": (0x17200000, 0x17260000)}
BIT = 1 << 30
CONTROL = 0x41000000
PHASES = "BMAE"


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def expected(i):
    # B=before expiry, M=masked but pending, A=active, E=after EOI.
    words = [i, 4, 19200000] + [0] * 9
    if i >= 1:
        words[3:5] = [5, BIT]
    if i >= 2:
        words[5:9] = [30, 1, BIT, 5]
    if i == 3:
        words[9] = 1
    return words


def verify(i, words, registers):
    need(words == expected(i), (PHASES[i], "guest", words))
    enabled, pending, active = [bool(n & BIT) for n in registers]
    need(enabled == (i >= 2), ("enable", registers))
    need(active == (i == 2), ("active", registers))
    if i != 2:  # level can still be high during active service
        need(pending == (i == 1), ("pending", registers))


def check_layout(raw):
    # The generic loader also installs a 1 MiB DTB at the start of virt RAM.
    need(raw[:6] == b"\x7fELF\x02\x01", "AArch64 ELF64 LE")
    need(struct.unpack_from("<HH", raw, 16) == (2, 183), "ET_EXEC EM_AARCH64")
    entry, off = struct.unpack_from("<QQ", raw, 24)
    need(struct.unpack_from("<HH", raw, 54) == (56, 1), "one program header")
    kind, flags, pos, va, pa, size, mem, _ = struct.unpack_from("<II6Q", raw, off)
    need(kind == 1 and flags == 5 and va == pa, "single RX load")
    need(0 < size <= mem and pos + size <= len(raw), "ELF extent")
    need(0x40100000 <= pa < pa + mem <= CONTROL, "DTB or mailbox overlap")
    need(pa <= entry < pa + size and entry == 0x40400000, "entry")
    return {"start": pa, "end": pa + mem, "entry": entry}


def reset_witness(registers, before, after):
    # The loader restores its own ROMs. The plain RAM mailbox is not a ROM.
    need(before == after and len(before) == 48, "unexpected mailbox change on reset")
    need(len(registers) == 3 and not any(w & BIT for w in registers),
         ("stale PPI after system_reset", registers))


def controls():
    count = 0
    for i, regs in enumerate([[0, 0, 0], [0, BIT, 0], [BIT, BIT, BIT], [BIT, 0, 0]]):
        verify(i, expected(i), regs)
        for k in range(15):
            if k == 13 and i == 2:
                continue
            words = expected(i)
            altered = regs.copy()
            if k < 12:
                words[k] ^= 1
            else:
                altered[k - 12] ^= BIT
            try:
                verify(i, words, altered)
            except ValueError:
                count += 1
            else:
                raise RuntimeError(f"false acceptance {i}/{k}")
    need(count == 59, count)
    retained = struct.pack("<12I", *expected(2))
    reset_witness([0, 0, 0], retained, retained)
    for registers, memory in [([BIT, 0, 0], retained), ([0, BIT, 0], retained),
                              ([0, 0, BIT], retained), ([0, 0, 0], bytes(48))]:
        try:
            reset_witness(registers, retained, memory)
        except ValueError:
            count += 1
        else:
            raise RuntimeError("stale or erased reset witness admitted")
    return count


class Channels:
    def __init__(self, path, process, stack):
        self.events = []
        self.seq = 0
        self.raw = stack.enter_context((OUT / "wire.log").open("wb", buffering=0))
        for name in ("qmp", "qtest"):
            sock = stack.enter_context(socket.socket(socket.AF_UNIX))
            sock.settimeout(4)
            end = time.monotonic() + 6
            while True:
                try:
                    sock.connect(str(path / name))
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    need(process.poll() is None and time.monotonic() < end, name)
                    time.sleep(.01)
            setattr(self, name, stack.enter_context(sock.makefile("rwb", buffering=0)))
        need("QMP" in json.loads(self.receive("qmp")), "greeting")
        self.call("qmp_capabilities")

    def send(self, name, msg):
        data = msg.encode("ascii") + b"\n"
        self.raw.write((name + "> ").encode() + data)
        need(getattr(self, name).write(data) == len(data), "short send")

    def receive(self, name):
        data = getattr(self, name).readline(65536)
        self.raw.write((name + "< ").encode() + data)
        need(data.endswith(b"\n"), "truncated response")
        return data

    def call(self, operation, **args):
        self.seq += 1
        self.send("qmp", json.dumps(dict(execute=operation, arguments=args, id=self.seq)))
        for _ in range(16):
            r = json.loads(self.receive("qmp"))
            if "event" in r:
                self.events.append(r["event"])
                continue
            need(r.get("id") == self.seq and "return" in r, r)
            return r["return"]
        raise RuntimeError("unmatched QMP reply")

    def read(self, address):
        self.send("qtest", f"readl {address:#x}")
        ok, value = self.receive("qtest").split()
        need(ok == b"OK", ok)
        return int(value, 16)

    def advance(self, step):
        need(step in (1, 2, 3), "control word")
        self.send("qtest", f"writel {CONTROL:#x} {step}")
        need(self.receive("qtest").strip() == b"OK", "write refused")


def exercise(mode, d, r, td, stack):
    elf = OUT / "timer.elf"
    uart = OUT / "uart.bin"
    cmd = [str(QEMU), "-S", "-nodefaults", "-nic", "none", "-display", "none",
           "-machine", "virt,gic-version=3,highmem=off,its=off", "-accel", "tcg",
           "-cpu", "cortex-a57,cntfrq=19200000", "-smp", "1", "-m", "128M",
           "-device", f"loader,file={elf},cpu-num=0", "-serial", f"file:{uart}",
           "-qmp", f"unix:{td}/qmp,server=on,wait=off",
           "-qtest", f"unix:{td}/qtest,server=on,wait=off", "-qtest-log", "/dev/null",
           "-d", "int,cpu_reset", "-D", str(OUT / "exceptions.log")]
    (OUT / "argv.json").write_text(json.dumps(cmd))
    stderr = stack.enter_context((OUT / "stderr.log").open("wb"))
    proc = subprocess.Popen(cmd, stderr=stderr)
    try:
        ch = Channels(td, proc, stack)
        prefix = b""
        observations = []
        resets = []
        last = None
        # First reset after clean EOI, second during the live handler at gate 2.
        for epoch, phases in enumerate((PHASES, PHASES[:3], PHASES)):
            if epoch:
                ch.call("system_reset")
            need(not ch.call("query-status")["running"], "running during reset")
            need(ch.events.count("RESET") == epoch, ch.events)
            if epoch:
                path = OUT / f"{epoch}-reset.bin"
                ch.call("pmemsave", val=CONTROL, size=48, filename=str(path))
                regs = [ch.read(r + 0x10000 + off) for off in (0x100, 0x200, 0x300)]
                reset_witness(regs, last, path.read_bytes())
                need(uart.read_bytes() == prefix, "phantom output during reset")
                resets.append(dict(epoch=epoch, previous=prefix[-1:].decode(), registers=regs))
            ids = [ch.read(base + 0xffe8) for base in (d, r)]
            need(all((v & 0xf0) == 0x30 for v in ids), ("PIDR2", ids))
            alt = MAPS["stock" if mode == "mapped" else "mapped"][0]
            need((ch.read(alt + 0xffe8) & 0xf0) != 0x30, "unexpected GIC alias")
            for i, letter in enumerate(phases):
                if i:
                    ch.advance(i)
                ch.call("cont")
                prefix += letter.encode()
                end = time.monotonic() + 4
                while time.monotonic() < end:
                    if uart.exists() and uart.stat().st_size >= len(prefix):
                        break
                    time.sleep(.005)
                ch.call("stop")
                need(not ch.call("query-status")["running"], "unstable snapshot")
                path = OUT / f"{epoch}-{letter}.bin"
                ch.call("pmemsave", val=CONTROL, size=48, filename=str(path))
                last = path.read_bytes()
                words = list(struct.unpack("<12I", last))
                regs = [ch.read(r + 0x10000 + off) for off in (0x100, 0x200, 0x300)]
                need(uart.read_bytes() == prefix, (prefix, uart.read_bytes(), words, regs))
                verify(i, words, regs)
                observations.append(dict(epoch=epoch, phase=letter, words=words, registers=regs))
        ch.call("quit")
        need(proc.wait(timeout=4) == 0, "QEMU exit")
        need(ch.events.count("SHUTDOWN") == 1 and ch.events.count("RESET") == 2, ch.events)
        trace = (OUT / "exceptions.log").read_bytes()
        need(trace.count(b"Taking exception") == trace.count(b"Taking exception 5 [IRQ]") == 3,
             "expected three IRQ entries only")
        chunks = trace.split(b"Taking exception 5 [IRQ]")[1:]
        need([chunk.count(b"Exception return") for chunk in chunks] == [1, 0, 1],
             "expected clean service, interrupted service, clean service")
        need(b"CPU Reset (CPU 0)" in chunks[1], "missing in-service reset")
        need(uart.read_bytes() == b"BMAEBMABMAE", "unexpected serial sequence")
        return dict(model=mode, events=ch.events, observations=observations,
                    resets=resets, exit=proc.returncode)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3)


def main(mode):
    count = controls()
    if mode == "controls":
        print(f"{count} altered guest/GIC observations rejected")
        return
    d, r = MAPS[mode]
    src = Path(__file__).with_name("timer.S")
    obj = OUT / "timer.o"
    elf = OUT / "timer.elf"
    subprocess.run(["aarch64-linux-gnu-as", "--defsym", f"GICD={d}", "--defsym",
                    f"GICR={r}", str(src), "-o", str(obj)], check=True)
    subprocess.run(["aarch64-linux-gnu-ld", "-Ttext=0x40400000", "-e", "_start",
                    str(obj), "-o", str(elf)], check=True)
    (OUT / "layout.json").write_text(json.dumps(check_layout(elf.read_bytes())))
    with (OUT / "guest.asm").open("wb") as stream:
        subprocess.run(["aarch64-linux-gnu-objdump", "-d", str(elf)], stdout=stream, check=True)
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        result = exercise(mode, d, r, Path(tmp), stack)
    result["mutations_rejected"] = count
    result["sha256"] = {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in (QEMU, src, elf, OUT / "model.dtb", OUT / "wire.log", OUT / "uart.bin")}
    (OUT / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main(sys.argv[1])
