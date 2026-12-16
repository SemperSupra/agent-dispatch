# SPDX-License-Identifier: GPL-2.0-or-later
"""A16 paired PL011 interrupt reset differential using A13 transport."""
import json
import os
import sys
import tempfile
import uuid
from pathlib import Path
import trial as t


def compile_guest(side):
    code = (t.HERE / f"stream-{side}.S").read_text().split("_start:\n", 1)[1]
    return t.a12.compile_guest(side, side, code)


RESETS = {"normal": 0, "late": 1, "repeated": 2, "silent": 0}
MODES = tuple(RESETS)


def plan(mode):
    base = t.expected()
    rows = {"initial": (t.ZERO.copy(), [0]*4, b""), "ready": base["ready"]}
    w = base["ready"][0].copy()
    tx = b""
    active = [0, 2, 0, 2]
    for i in range(4 + RESETS[mode]):
        def add(label, regs=active):
            rows[f"{i}-{label}"] = (w.copy(), regs, tx)

        epoch, seq, a, b = w[:4]
        w[4] = epoch
        w[5:11] = [epoch, seq, a+b]*2
        tx += bytes([epoch])
        add("pending", t.PENDING)
        w[21:24] = [i+1, 33, epoch]
        w[27:29] = [2, 16]
        w[30] += 1
        add("query")
        w[31] = 256*w[30]+epoch
        add("confirmed")
        if i < RESETS[mode]:
            add("reset")
        w[30] += 1
        add("recheck")
        if mode == "silent" and i == 0:
            w[25] += 1
            w[30] += 1
            add("timeout")
        if i < RESETS[mode]:
            w[4] += 1
        w[31] = 256*w[30]+w[4]
        add("live")
        w[11] = w[29] = w[4]
        w[26] += 1
        if epoch != w[4]:
            w[16:18] = [epoch, a+b]
            w[12] += 1
            w[0] = w[4]
            w[2] += 100
            add("rejected", t.QUIET)
        else:
            w[13:15] = [epoch, a+b]
            w[24] += 1
            if w[24] < 4:
                w[1] += 1
                w[2] += 1
            add("accepted", t.QUIET)
    rows["repeat"] = (w.copy(), t.QUIET, tx)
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
                reset = stage in ("initial", "ready") or stage.endswith("-reset") or (
                    stage.endswith("-recheck") and int(stage.split("-")[0]) < RESETS[mode])
                t.check(cr == (0x300 if reset else 0x101), (stage, cr))
                seen.append(stage)

            ap.paused()
            t.check(ap.test("write 0x40200000 128 0x"+t.a12.pack(t.ZERO).hex()) == "OK", "init")
            snap("initial")
            ap.run()
            snap("ready")
            for i in range(4 + RESETS[mode]):
                dsp.run()
                snap(f"{i}-pending")
                ap.run()
                snap(f"{i}-query")
                dsp.run()
                snap(f"{i}-confirmed")
                if i < RESETS[mode]:
                    dsp.call("system_reset")
                    snap(f"{i}-reset")
                ap.run()
                snap(f"{i}-recheck")
                if mode == "silent" and i == 0:
                    ap.run(1.3)
                    snap(f"{i}-timeout")
                dsp.run()
                snap(f"{i}-live")
                ap.run()
                snap(f"{i}-rejected" if i < RESETS[mode] else f"{i}-accepted")
            dsp.run()
            ap.run()
            snap("repeat")
    t.check(seen == list(t.PLAN), "coverage")
    t.check(dsp.events.count("RESET") == RESETS[mode] and "RESET" not in ap.events, "reset ownership")
    trace = (t.O / f"{cpu}-arm.trace").read_bytes()
    t.check(trace.count(b"Taking exception") == trace.count(b"Taking exception 5 [IRQ]") == 4 + RESETS[mode],
            "interrupt count")
    t.check(trace.count(b"Exception return from AArch64 EL1") == 4 + RESETS[mode], "return count")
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
