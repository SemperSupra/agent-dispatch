# SPDX-License-Identifier: GPL-2.0-or-later
"""A17 paired PL011 interrupt reset differential using A13 transport."""
import json
import os
import sys
import tempfile
import uuid
from pathlib import Path
import trial as t


def compile_guest(side):
    code = (t.HERE / f"commit-{side}.S").read_text().split("_start:\n", 1)[1]
    return t.a12.compile_guest(side, side, code)


RESETS = {"normal": 0, "before": 2, "after": 1, "prepare-stall": 0, "decision-stall": 0}
MODES = tuple(RESETS)


def count(mode):
    return 4 + (2 if mode == "before" else int(mode.endswith("stall")))


def plan(mode):
    base = t.expected()
    rows = {"initial": (t.ZERO.copy(), [0]*4, b""), "ready": base["ready"]}
    w = base["ready"][0].copy()
    w[4] = 1
    tx = b""
    active = [0, 2, 0, 2]
    for i in range(count(mode)):
        def add(label, regs=active):
            rows[f"{i}-{label}"] = (w.copy(), regs, tx)

        epoch, seq, a, b = w[:4]
        w[6] = seq
        w[8:11] = [epoch, seq, a+b]
        tx += bytes([epoch])
        if w[7]:
            w[5] = 256*w[7]+epoch
            add("resignal", t.PENDING)
            w[21] += 1
        else:
            add("pending", t.PENDING)
            w[21:24] = [i+1, 33, epoch]
            w[27:29] = [2, 16]
            w[30] = i+1
            add("query")
            if not (mode == "prepare-stall" and i == 0):
                w[31] = 256*w[30]+epoch
                add("prepared")
                w[7] = w[30]
                add("requested")
            if mode.endswith("stall") and i == 0:
                w[25] = 2 if mode == "prepare-stall" else 1
                w[26] += 1
                add("expired", t.QUIET)
                add("offline", t.QUIET)
                continue
            if mode == "before" and i < 2:
                add("reset")
                w[4] += 1
            w[5] = 256*w[7]+w[4]
            add("decision")
            if mode == "after" and i == 0:
                add("reset")
                w[4] += 1
                add("retained")
        w[0] = w[11] = w[4]
        w[29] = w[5] & 255
        w[7] = 0
        w[26] += 1
        if epoch != w[29]:
            w[16:18] = [epoch, a+b]
            w[12] += 1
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
                reset = stage in ("initial", "ready") or stage.endswith("-reset")
                t.check(cr == (0x300 if reset else 0x101), (stage, cr))
                seen.append(stage)

            ap.paused()
            t.check(ap.test("write 0x40200000 128 0x"+t.a12.pack(t.ZERO).hex()) == "OK", "init")
            snap("initial")
            ap.run()
            snap("ready")
            for i in range(count(mode)):
                dsp.run()
                if mode == "decision-stall" and i == 1:
                    snap("1-resignal")
                    ap.run()
                    snap("1-accepted")
                    continue
                snap(f"{i}-pending")
                ap.run()
                snap(f"{i}-query")
                if not (mode == "prepare-stall" and i == 0):
                    dsp.run()
                    snap(f"{i}-prepared")
                    ap.run()
                    snap(f"{i}-requested")
                if mode.endswith("stall") and i == 0:
                    ap.run(2.4)
                    snap("0-expired")
                    ap.run(1.2)
                    snap("0-offline")
                    continue
                reject = mode == "before" and i < 2
                if reject:
                    dsp.call("system_reset")
                    snap(f"{i}-reset")
                dsp.run()
                snap(f"{i}-decision")
                if mode == "after" and i == 0:
                    dsp.call("system_reset")
                    snap("0-reset")
                    dsp.run()
                    snap("0-retained")
                ap.run()
                snap(f"{i}-rejected" if reject else f"{i}-accepted")
            dsp.run()
            ap.run()
            snap("repeat")
    t.check(seen == list(t.PLAN), "coverage")
    t.check(dsp.events.count("RESET") == RESETS[mode] and "RESET" not in ap.events, "reset ownership")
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
