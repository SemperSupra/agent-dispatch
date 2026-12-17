# SPDX-License-Identifier: GPL-2.0-or-later
"""A15 paired PL011 interrupt reset differential using A13 transport."""
import json
import os
import sys
import tempfile
import uuid
from pathlib import Path
import trial as t


def compile_guest(side):
    code = (t.HERE / f"recovery-{side}.S").read_text().split("_start:\n", 1)[1]
    return t.a12.compile_guest(side, side, code)


MODES = ("normal", "before-ack", "in-handler")


def plan(mode):
    base = t.expected()
    rows = {"initial": (t.ZERO.copy(), [0]*4, b""), "ready": base["ready"]}
    w = base["late"][0].copy()
    w[4] = 1
    rows["queued"] = (w.copy(), t.PENDING, t.TX[:1])
    if mode == "before-ack":
        rows["reset-paused"] = rows["queued"]
    w[21:29] = [1, 33, 1, 0, 0, 0, 2, 16]
    w[30] = 1
    active = [0, 2, 0, 2]
    rows["challenge"] = (w.copy(), active, t.TX[:1])
    if mode == "in-handler":
        rows["reset-paused"] = rows["challenge"]
    w[4] = w[31] = 1 if mode == "normal" else 2
    rows["confirmed"] = (w.copy(), active, t.TX[:1])
    if mode == "normal":
        w[13:15] = [1, 32]
        w[24] = w[26] = w[29] = 1
        rows["accepted"] = rows["repeat"] = (w, t.QUIET, t.TX[:1])
    else:
        for stage in ("refused", "published", "fresh-held", "fresh-pending",
                      "accepted", "duplicate-pending", "duplicate", "repeat"):
            words, regs, tx = base[stage]
            rows[stage] = (words[:30] + [1, 2], regs, tx)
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
                reset = stage in ("initial", "ready", "reset-paused") or (stage == "challenge" and mode == "before-ack")
                t.check(cr == (0x300 if reset else 0x101), (stage, cr))
                seen.append(stage)

            ap.paused()
            t.check(ap.test("write 0x40200000 128 0x"+t.a12.pack(t.ZERO).hex()) == "OK", "init")
            snap("initial")
            ap.run()
            snap("ready")
            dsp.run()
            snap("queued")
            if mode == "before-ack":
                dsp.call("system_reset")
                snap("reset-paused")
            ap.run()
            snap("challenge")
            if mode == "in-handler":
                dsp.call("system_reset")
                snap("reset-paused")
            dsp.run()
            snap("confirmed")
            ap.run()
            if mode != "normal":
                snap("refused")
                dsp.run()
                snap("published")
                ap.run()
                snap("fresh-held")
                dsp.paused()
                t.check(dsp.test("writel 0x300000 1") == "OK", "fresh release")
                dsp.run()
                snap("fresh-pending")
                ap.run()
            snap("accepted")
            if mode != "normal":
                dsp.run()
                snap("duplicate-pending")
                ap.run()
                snap("duplicate")
            dsp.run()
            ap.run()
            snap("repeat")
    t.check(seen == list(t.PLAN), "coverage")
    t.check(dsp.events.count("RESET") == int(mode != "normal") and "RESET" not in ap.events, "reset ownership")
    trace = (t.O / f"{cpu}-arm.trace").read_bytes()
    t.check(trace.count(b"Taking exception") == trace.count(b"Taking exception 5 [IRQ]") == (1 if mode == "normal" else 3),
            "interrupt count")
    t.check(trace.count(b"Exception return from AArch64 EL1") == (1 if mode == "normal" else 3), "return count")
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
