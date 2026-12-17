# SPDX-License-Identifier: GPL-2.0-or-later
"""A19 paired PL011 interrupt reset differential using A13 transport."""
import json
import os
import sys
import tempfile
import uuid
from pathlib import Path
import trial as t


def compile_guest(side):
    code = (t.HERE / f"late-{side}.S").read_text().split("_start:\n", 1)[1]
    return t.a12.compile_guest(side, side, code)


MODES = ("first", "prepare", "decision", "resume", "withheld")


def count(mode):
    return dict(first=4, prepare=5, decision=5, resume=4, withheld=1)[mode]


def plan(mode):
    w = t.ZERO.copy()
    tx = b""
    rows = {}
    off = [0]*4
    active = [0, 2, 0, 2]

    def add(name, regs=t.QUIET):
        rows[name] = (w.copy(), regs, tx)

    add("initial", off)
    w = t.expected()["ready"][0].copy()
    add("ready")
    w[4] = 1
    w[8:11] = [1, 7, 32]
    add("staged")
    w[6] = 7
    add("armed")
    if mode != "first":
        tx = bytes([1])
        add("pending", t.PENDING)
        w[21:24] = [1, 33, 1]
        w[27:31] = [2, 16, 0, 1]
        add("query", active)
        if mode != "prepare":
            w[31] = 257
            add("prepared", active)
            w[7] = 1
            add("requested", active)
        w[25:27] = [2 if mode == "prepare" else 1, 1]
        add("expired")
    add("paused")
    w[20] = 3 if w[7] else 2
    w[16:18] = [4, 498]
    add("isolated", off)
    w[4] = epoch = 1 if mode == "resume" else 2
    tx += bytes([1])
    add("late", [16, 0, 2, 0])
    w[20] = 4
    add("drained", off)
    add("held", off)
    if mode == "withheld":
        add("repeat", off)
        return rows
    if w[7]:
        w[5] = 256 + epoch
    w[6] = 8
    add("ack", off)
    if w[7]:
        w[29] = epoch
        w[7] = 0
        if epoch == 1:
            w[13:15] = [1, 32]
            w[24] = 1
            w[1:3] = [8, 10]
        else:
            w[12] = 1
    w[0] = w[11] = epoch
    w[6] = 7
    w[20] = 5
    add("enabled")
    add("quiet")
    for i in range(w[24], 4):
        w[8:11] = [epoch, 7+i, 32+i]
        tx += bytes([epoch])
        add(f"{i}-pending", t.PENDING)
        w[21] += 1
        w[22:24] = [33, epoch]
        w[27:29] = [2, 16]
        w[30] = w[21]
        add(f"{i}-query", active)
        w[31] = 256*w[30]+epoch
        add(f"{i}-prepared", active)
        w[7] = w[30]
        add(f"{i}-requested", active)
        w[5] = w[31]
        add(f"{i}-decision", active)
        w[7] = 0
        w[29] = epoch
        w[26] += 1
        w[13:15] = [epoch, 32+i]
        w[24] += 1
        if i < 3:
            w[1] += 1
            w[2] += 1
        add(f"{i}-accepted")
    add("repeat")
    return rows


def exercise(cpu, mode, ae, de):
    run = dict(trial=uuid.uuid4().hex, cpu=cpu, mode=mode, source=os.environ["PIN"],
               provider=os.environ["GITHUB_RUN_ID"], attempt=os.environ["GITHUB_RUN_ATTEMPT"])
    (t.O / "assignment.json").write_text(json.dumps(run))
    seen = []
    with tempfile.TemporaryDirectory() as tmp, (t.O / "phases.jsonl").open("w") as log:
        td = Path(tmp)
        ram = t.a12.backing(td / "ram")
        serial = t.O / f"{cpu}-tx.bin"
        with t.machine(td, cpu, "arm", ae) as ap, t.machine(td, cpu, "dsp", de) as dsp:
            def snap(stage):
                av, dv = ap.snapshot(stage), dsp.snapshot(stage)
                with ram.open("rb") as f:
                    f.seek(t.MAIL)
                    raw = f.read(t.N)
                (t.O / f"{cpu}-host.{stage}.bin").write_bytes(raw)
                regs = ap.read_regs()
                cr = int(dsp.test("readl 0x10000030").split()[1], 16)
                sent = serial.read_bytes()
                words = t.a12.words(raw)
                t.record(log, trial=run["trial"], phase=stage, words=words,
                         tx=sent.hex(), registers=regs, dsp_cr=cr)
                t.verify(stage, [av, dv, words], regs, sent)
                reset = stage in ("initial", "ready") or (
                    stage in ("paused", "isolated") and mode != "resume")
                t.check(cr == (0x300 if reset else 0x101), (stage, cr))
                seen.append(stage)

            ap.paused()
            t.check(ap.test("write 0x40200000 128 0x"+t.a12.pack(t.ZERO).hex()) == "OK", "init")
            snap("initial")
            ap.run()
            snap("ready")
            dsp.run()
            snap("staged")
            ap.run()
            snap("armed")
            if mode != "first":
                dsp.run()
                snap("pending")
                ap.run()
                snap("query")
                if mode != "prepare":
                    dsp.run()
                    snap("prepared")
                    ap.run()
                    snap("requested")
                ap.run(2.4)
                snap("expired")
            if mode != "resume":
                dsp.call("system_reset")
            snap("paused")
            ap.run(3.5)
            snap("isolated")
            dsp.run()
            snap("late")
            ap.run()
            snap("drained")
            ap.run(1.0)
            snap("held")
            if mode != "withheld":
                dsp.run()
                snap("ack")
                ap.run()
                snap("enabled")
                ap.run()
                snap("quiet")
                for i in range(int(mode == "resume"), 4):
                    for step, guest in (("pending", dsp), ("query", ap),
                                        ("prepared", dsp), ("requested", ap),
                                        ("decision", dsp), ("accepted", ap)):
                        guest.run()
                        snap(f"{i}-{step}")
                dsp.run()
            ap.run()
            snap("repeat")
    t.check(seen == list(t.PLAN), "coverage")
    t.check(dsp.events.count("RESET") == int(mode != "resume") and "RESET" not in ap.events, "reset ownership")
    trace = (t.O / f"{cpu}-arm.trace").read_bytes()
    t.check(trace.count(b"Taking exception") == trace.count(b"Taking exception 5 [IRQ]") == count(mode),
            "interrupt count")
    t.check(trace.count(b"Exception return from AArch64 EL1") == count(mode), "return count")
    run.update(phases=seen, arm_events=ap.events, dsp_events=dsp.events,
               irq=33, guest_sha256=[t.a12.digest(x) for x in (ae, de)])
    (t.O / "result.json").write_text(json.dumps(run, indent=2))
    print(run)


if __name__ == "__main__":
    t.O.mkdir(exist_ok=True)
    for case in MODES:
        t.PLAN = plan(case)
        t.controls()
    if sys.argv[1:] != ["--offline"]:
        ae, de = compile_guest("arm"), compile_guest("dsp")
        if sys.argv[1:] != ["--compile"]:
            mode = os.environ["MODE"]
            t.check(mode in MODES and sys.argv[1] in ("v68", "v73"), "fixture")
            t.PLAN = plan(mode)
            exercise(sys.argv[1], mode, ae, de)
