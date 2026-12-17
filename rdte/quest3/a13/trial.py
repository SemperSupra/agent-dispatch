#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Synthetic PL011 link between two native QEMU processes. No host IRQ injection."""
import contextlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import a12_paired_reset as a12

O = a12.O
MAIL = 0x200000
GATE = 0x300000
N = 128
GICD = 0x17200000
REGS = (0x09000040, GICD + 0x104, GICD + 0x204, GICD + 0x304)
QUIET = [0, 2, 0, 0]
PENDING = [16, 2, 2, 0]
TX = bytes([1, 2, 2])
ZERO = [0] * 18 + [0xA55A3CC3, 0x5AA5C33C] + [0] * 12


def check(ok, message):
    if not ok:
        raise ValueError(message)


def guest(side, direct=False):
    # Reuse A12's single, read/execute-only segment linker and ELF checks.
    src = "direct" if side == "dsp" and direct else side
    prefix, marker, body = (HERE / (src + ".S")).read_text().partition("_start:\n")
    check(marker and prefix.endswith(".text\n.global _start\n"), "guest source header")
    path = a12.compile_guest(side, side, body)
    ident = json.loads((O / (side + ".identity.json")).read_text())
    lo = ident["offset"]
    check(lo >= GATE + 4 and lo + ident["loads"][0][1] <= a12.SIZE, "guest extent")
    return path


def expected():
    # Phases explicitly distinguish data visibility from notification and service.
    table = {}
    w = ZERO.copy()

    def add(name, tx=0, pending=False):
        table[name] = (w.copy(), PENDING if pending else QUIET, TX[:tx])

    w[0:4] = [1, 7, 9, 23]
    w[11] = w[20] = 1
    add("ready")
    w[4:8] = [1, 1, 7, 32]
    for name in ("staged", "no-reset", "reset-paused"):
        add(name)
    w[4] = 2
    w[8:11] = [1, 7, 32]
    add("late")
    w[11] = w[29] = 2
    add("late-held")
    add("late-pending", 1, True)
    w[0:4] = [2, 7, 100, 21]
    w[12] = 1
    w[16:18] = [1, 32]
    w[21:29] = [1, 33, 1, 0, 0, 1, 2, 16]
    add("refused", 1)
    w[8:11] = [2, 7, 121]
    add("published", 1)
    add("fresh-held", 1)
    add("fresh-pending", 2, True)
    w[13:15] = [2, 121]
    w[21:29] = [2, 33, 2, 1, 0, 2, 2, 16]
    add("accepted", 2)
    add("duplicate-pending", 3, True)
    w[21] = w[26] = 3
    w[25] = 1
    add("duplicate", 3)
    add("repeat", 3)
    return table


PLAN = expected()


def verify(name, views, regs, tx):
    words, state, sent = PLAN[name]
    check(views == [words] * 3 and regs == state and tx == sent,
          (name, views, regs, tx.hex()))


def controls():
    refused = 0
    for name, (words, state, sent) in PLAN.items():
        verify(name, [words] * 3, state, sent)
        for k in range(32 * 4 + 5):
            views = [words.copy() for _ in range(3)]
            regs, serial = state.copy(), sent
            if k < 128:
                slot, idx = divmod(k, 32)
                for i in range(3):
                    if i == slot or slot == 3:
                        views[i][idx] ^= 1
            elif k < 132:
                regs[k - 128] ^= (16 if k == 128 else 2)
            else:
                serial += b"\x02"
            try:
                verify(name, views, regs, serial)
            except ValueError:
                refused += 1
            else:
                raise RuntimeError(f"mutation accepted {name}/{k}")
    check(refused == 133 * len(PLAN), "incomplete coverage")
    print(f"{len(PLAN)} stages, {refused} altered observations refused")
    return refused


def record(fp, **fields):
    fp.write(json.dumps(dict(t_ns=time.monotonic_ns(), **fields)) + "\n")
    fp.flush()


class Monitor:
    def __init__(self, path, tag, base, proc, stack):
        self.tag, self.base, self.seq = tag, base, 0
        self.events = []
        self.log = stack.enter_context((O / (tag + ".jsonl")).open("w"))
        record(self.log, pid=proc.pid, start_ticks=Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()[19])
        for kind in ("qmp", "qt"):
            sk = stack.enter_context(socket.socket(socket.AF_UNIX))
            sk.settimeout(4)
            end = time.monotonic() + 6
            while True:
                try:
                    sk.connect(str(path.with_suffix("." + kind)))
                    break
                except (FileNotFoundError, ConnectionRefusedError):
                    check(proc.poll() is None and time.monotonic() < end, tag + " startup")
                    time.sleep(.01)
            setattr(self, kind, stack.enter_context(sk.makefile("rwb", buffering=0)))
        greeting = json.loads(self.qmp.readline(65536))
        record(self.log, greeting=greeting)
        check("QMP" in greeting, tag)
        self.call("qmp_capabilities")
        self.paused()

    def call(self, cmd, **args):
        self.seq += 1
        tx = dict(execute=cmd, arguments=args, id=self.seq)
        data = (json.dumps(tx) + "\n").encode()
        check(self.qmp.write(data) == len(data), "short send")
        for _ in range(16):
            rx = json.loads(self.qmp.readline(65536))
            if "event" in rx:
                self.events.append(rx["event"])
                record(self.log, event=rx)
                continue
            record(self.log, tx=tx, rx=rx)
            check(rx.get("id") == self.seq and "return" in rx, rx)
            return rx["return"]
        raise RuntimeError("no correlated response")

    def paused(self):
        check(self.call("query-status")["running"] is False, self.tag + " running")

    def test(self, msg):
        data = (msg + "\n").encode()
        check(self.qt.write(data) == len(data), "short send")
        answer = self.qt.readline(1024).decode().strip()
        record(self.log, qtest_tx=msg, qtest_rx=answer)
        check(answer.split()[0] == "OK", answer)
        return answer

    def snapshot(self, name):
        self.paused()
        f = O / f"{self.tag}.{name}.bin"
        self.call("pmemsave", val=self.base + MAIL, size=N, filename=str(f))
        return a12.words(f.read_bytes())

    def read_regs(self):
        return [int(self.test(f"readl {a:#x}").split()[1], 16) for a in REGS]

    def run(self, delay=.10):
        self.call("cont")
        time.sleep(delay)
        self.call("stop")
        self.paused()


@contextlib.contextmanager
def machine(td, cpu, side, elf):
    tag = f"{cpu}-{side}"
    arm = side == "arm"
    exe = Path("paired/qemu-system-" + ("aarch64" if arm else "hexagon")).resolve()
    path = td / side
    uart = f"socket,id=bell,path={td}/bell"
    uart += ",server=on,wait=off" if arm else f",server=off,logfile={O}/{cpu}-tx.bin"
    machine_type = "virt,memory-backend=ram"
    if arm:
        machine_type += ",gic-version=3,highmem=off,its=off"
    args = [str(exe), "-S", "-nodefaults", "-nic", "none", "-display", "none",
            "-monitor", "none", "-machine", machine_type, "-accel", "tcg",
            "-cpu", "cortex-a57" if arm else cpu, "-smp", "1", "-m", "64M",
            "-chardev", uart, "-serial", "chardev:bell",
            "-object", f"memory-backend-file,id=ram,size=64M,mem-path={td}/ram,share=on",
            "-qmp", f"unix:{path}.qmp,server=on,wait=off",
            "-qtest", f"unix:{path}.qt,server=on,wait=off", "-qtest-log", "/dev/null",
            "-d", "in_asm,int,cpu_reset" if arm else "in_asm,cpu_reset",
            "-D", str(O / (tag + ".trace"))]
    args += ["-device", f"loader,file={elf},cpu-num=0"] if arm else ["-kernel", str(elf)]
    (O / (tag + ".args.json")).write_text(json.dumps(args, indent=2))
    with contextlib.ExitStack() as stack:
        err = stack.enter_context((O / (tag + ".stderr")).open("wb"))
        p = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=err)
        try:
            vm = Monitor(path, tag, 0x40000000 if arm else 0, p, stack)
            yield vm
            vm.call("quit")
            rc = p.wait(timeout=5)
            record(vm.log, exit=rc)
            check(rc == 0 and vm.events.count("SHUTDOWN") == 1, tag + " shutdown")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=3)


def exercise(cpu, ae, de, mode):
    live = mode == "live"
    run = dict(trial=uuid.uuid4().hex, cpu=cpu, mode=mode,
               source=os.environ["PIN"],
               provider=os.environ["GITHUB_RUN_ID"], attempt=os.environ["GITHUB_RUN_ATTEMPT"])
    (O / "assignment.json").write_text(json.dumps(run))
    with tempfile.TemporaryDirectory(prefix="a13-") as tmp, (O / "phases.jsonl").open("w") as log:
        td = Path(tmp)
        ram = a12.backing(td / "ram")
        serial = O / f"{cpu}-tx.bin"
        seen = []
        with machine(td, cpu, "arm", ae) as ap, machine(td, cpu, "dsp", de) as dsp:
            check((td / "bell").is_socket(), "direct UART link")
            ap.paused()
            check(ap.test("write 0x40200000 128 0x" + a12.pack(ZERO).hex()) == "OK", "init")

            def snapshot(name):
                av = ap.snapshot(name)
                dv = dsp.snapshot(name)
                with ram.open("rb") as f:
                    f.seek(MAIL)
                    raw = f.read(N)
                (O / f"{cpu}-host.{name}.bin").write_bytes(raw)
                views = [av, dv, a12.words(raw)]
                regs = ap.read_regs()
                cr = int(dsp.test("readl 0x10000030").split()[1], 16)
                sent = serial.read_bytes()
                record(log, trial=run["trial"], phase=name, registers=regs,
                       tx=sent.hex(), words=views[2], dsp_cr=cr)
                if name not in ("initial", "ready", "reset-paused"):
                    check(cr == 0x101, (name, "DSP TX enable", cr))
                if name == "initial":
                    check(views == [ZERO] * 3 and not sent, name)
                else:
                    verify(name, views, regs, sent)
                    seen.append(name)

            def pulse(step, label):
                # Grant permission to transmit. The host writes neither a
                # completion nor UART/GIC state. The transmitter is guest code.
                ap.paused()
                dsp.paused()
                check(dsp.test(f"writel {GATE:#x} {step}") == "OK", "grant")
                if live:
                    # The receiver is running before TX. No stop between
                    # transmitter activation and observed guest EOI.
                    ap.call("cont")
                    dsp.call("cont")
                    deadline = time.monotonic() + 3
                    with ram.open("rb", buffering=0) as f:
                        while time.monotonic() < deadline:
                            f.seek(MAIL + 104)
                            done = int.from_bytes(f.read(4), "little")
                            if done >= step:
                                break
                            time.sleep(.005)
                    record(log, trial=run["trial"], eoi_seen=done, step=step)
                    time.sleep(.02)
                    dsp.call("stop")
                    ap.call("stop")
                    check(done == step, ("live EOI", done, step))
                    return
                dsp.run()
                deadline = time.monotonic() + 2
                while ap.read_regs() != PENDING and time.monotonic() < deadline:
                    time.sleep(.02)
                snapshot(label + "-pending")
                ap.run()

            snapshot("initial")
            ap.run()
            snapshot("ready")
            dsp.run()
            snapshot("staged")
            ap.run()
            dsp.run()
            snapshot("no-reset")
            dsp.call("system_reset")
            snapshot("reset-paused")
            check(dsp.events.count("RESET") == 1, "reset missing")
            direct = mode in ("arm-first", "dsp-first")
            if direct:
                first, second = (ap, dsp) if mode == "arm-first" else (dsp, ap)
                first.call("cont")
                time.sleep(.025)
                second.call("cont")
                deadline = time.monotonic() + 4
                done = 0
                with ram.open("rb", buffering=0) as f:
                    while time.monotonic() < deadline:
                        f.seek(MAIL + 104)
                        done = int.from_bytes(f.read(4), "little")
                        if done == 3:
                            break
                        time.sleep(.002)
                record(log, trial=run["trial"], eoi_seen=done, order=mode)
                time.sleep(.025)
                second.call("stop")
                first.call("stop")
                snapshot("duplicate")
                check(done == 3, "missing direct completion")
            else:
                dsp.run()
                snapshot("late")
                ap.run()
                snapshot("late-held")
                pulse(1, "late")
                snapshot("refused")
                dsp.paused()
                check(dsp.test(f"writel {GATE+4:#x} 1") == "OK", "allow fresh computation")
                dsp.run()
                snapshot("published")
                ap.run()
                snapshot("fresh-held")
                pulse(2, "fresh")
                snapshot("accepted")
                pulse(3, "duplicate")
                snapshot("duplicate")
            dsp.call("cont")
            ap.run()
            dsp.call("stop")
            snapshot("repeat")
            order = (["ready", "staged", "no-reset", "reset-paused", "duplicate", "repeat"]
                     if direct else [p for p in PLAN if not (live and p.endswith("-pending"))])
            check(seen == order, "phase order")
        check("RESET" not in ap.events and dsp.events.count("RESET") == 1, "reset ownership")
        check(serial.read_bytes() == TX, "TX changed after stop")
        trace = (O / (cpu + "-arm.trace")).read_bytes()
        check(trace.count(b"Taking exception") == trace.count(b"Taking exception 5 [IRQ]") == 3,
              "ARM exception count")
        check(trace.count(b"Exception return from AArch64 EL1") == 3, "ARM returns")
        run.update(arm_events=ap.events, dsp_events=dsp.events, phases=seen,
                   irq=33, tx=TX.hex(), accepted=121, rejected=32,
                   transport="synthetic paired PL011 over direct Unix socket")
        run["sha256"] = {p.name: a12.digest(p) for p in (ae, de, serial,
                         Path("paired/qemu-system-aarch64"), Path("paired/qemu-system-hexagon"),
                         O / "phases.jsonl", O / (cpu + "-arm.trace"))}
        (O / "result.json").write_text(json.dumps(run, indent=2) + "\n")
        print(json.dumps(run))


if __name__ == "__main__":
    O.mkdir(exist_ok=True)
    controls()
    if sys.argv[1:] != ["--offline"]:
        check(sys.argv[1:] in (["--compile"], ["v68"], ["v73"]), "mode")
        mode = os.environ.get("MODE", "arm-first")
        ae, de = guest("arm"), guest("dsp", mode in ("arm-first", "dsp-first"))
        if sys.argv[1] != "--compile":
            check(mode in ("live", "paused", "arm-first", "dsp-first"), "schedule")
            exercise(sys.argv[1], ae, de, mode)
