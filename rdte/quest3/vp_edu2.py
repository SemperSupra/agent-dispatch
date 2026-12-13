#!/usr/bin/env python3
"""Public-only VP-EDU2 QEMU device-fault isolation and independent recovery.

VP-EDU1's accepted safe EDU DMA positive control is run BEFORE and AFTER a
deliberately fatal 4097-byte internal-buffer DMA on a DIFFERENT fresh QEMU
process. Expected host-process termination is not memory-integrity proof.
No Quest firmware, real hardware, private artifacts or general fault injector.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

import vp_edu1 as base

SCHEMA = "quest3-vp-edu2-protector/v1"
SCOPE = "public-synthetic-qemu-edu-fault-isolation"
ERROR = "qemu: hardware error: EDU: DMA range"
TRIGGER = "EDU_DMA_INTERNAL_OOB_4097"
FATAL_CLASS = "EXPECTED_SYNTHETIC_EDU_QEMU_HARDWARE_ERROR"


def verify(d):
    if not isinstance(d, dict) or set(d) != {
            "schema", "scope", "before", "fault", "after",
            "installed_qemu_binary_sha256"} or (
            d["schema"], d["scope"]) != (SCHEMA, SCOPE):
        raise ValueError("unrecognized protector receipt")
    digest = d["installed_qemu_binary_sha256"]
    if not isinstance(digest, str) or len(digest) != 64 or any(
            x not in "0123456789abcdef" for x in digest):
        raise ValueError("invalid QEMU identity")
    for name in ("before", "after"):
        p = d[name]
        if not isinstance(p, dict) or set(p) != {
                "stage", "receipt_sha256", "qmp_destination_sha256",
                "successful_events", "retired", "qemu_binary_sha256"}:
            raise ValueError("missing positive original evidence")
        if p["stage"] != name or p["retired"] is not True or (
                type(p["successful_events"]) is not int or
                p["successful_events"] != len(base.EVENTS)) or (
                p["qmp_destination_sha256"] != base.sha(base.PAYLOAD)) or (
                p["qemu_binary_sha256"] != digest):
            raise ValueError("positive process did not independently qualify")
        h = p["receipt_sha256"]
        if not isinstance(h, str) or len(h) != 64 or any(
                x not in "0123456789abcdef" for x in h):
            raise ValueError("positive evidence hash missing")
    f = d["fault"]
    if not isinstance(f, dict) or set(f) != {
            "trigger", "classification", "process_exit_code",
            "failed_process_retired", "hardware_error_observed",
            "stderr_sha256", "qmp_and_qtest_connected",
            "guard_survival_proven", "actual_quest_claim",
            "guest_memory_integrity_claim", "attempts"}:
        raise ValueError("incorrect fault semantics")
    if (f["trigger"] != TRIGGER or f["classification"] != FATAL_CLASS or
        type(f["process_exit_code"]) is not int or f["process_exit_code"] == 0 or
        f["failed_process_retired"] is not True or
        f["hardware_error_observed"] is not True or
        f["qmp_and_qtest_connected"] is not True or
        f["guard_survival_proven"] is not False or
        f["actual_quest_claim"] is not False or
        f["guest_memory_integrity_claim"] is not None or
        f["attempts"] != 1):
        raise ValueError("missing bounded crash, rollback or uncertainty")
    h = f["stderr_sha256"]
    if not isinstance(h, str) or len(h) != 64 or any(
            x not in "0123456789abcdef" for x in h):
        raise ValueError("original crash stdout/stderr digest missing")
    if d["before"]["receipt_sha256"] == d["after"]["receipt_sha256"]:
        # Same receipt byte content can recur legitimately. Stages run under
        # separate QEMU processes; equality of deterministic receipts is not
        # evidence that they are one process, or reason to reject.
        pass
    return True


def example():
    return {
        "schema": SCHEMA, "scope": SCOPE,
        "installed_qemu_binary_sha256": "a" * 64,
        "before": {"stage": "before", "receipt_sha256": "b" * 64,
                   "qmp_destination_sha256": base.sha(base.PAYLOAD),
                   "successful_events": len(base.EVENTS), "retired": True,
                   "qemu_binary_sha256": "a" * 64},
        "after": {"stage": "after", "receipt_sha256": "c" * 64,
                  "qmp_destination_sha256": base.sha(base.PAYLOAD),
                  "successful_events": len(base.EVENTS), "retired": True,
                  "qemu_binary_sha256": "a" * 64},
        "fault": {"trigger": TRIGGER, "classification": FATAL_CLASS,
                  "process_exit_code": -6, "failed_process_retired": True,
                  "hardware_error_observed": True,
                  "stderr_sha256": "d" * 64,
                  "qmp_and_qtest_connected": True,
                  "guard_survival_proven": False, "actual_quest_claim": False,
                  "guest_memory_integrity_claim": None, "attempts": 1}
    }


def selftest():
    fixture = example()
    assert verify(fixture)
    cases = []
    for key in ("schema", "scope", "installed_qemu_binary_sha256"):
        x = copy.deepcopy(fixture)
        x[key] = "bad"
        cases.append(x)
    for stage in ("before", "after"):
        for key, value in (("stage", "wrong"), ("receipt_sha256", "invalid"),
                           ("qmp_destination_sha256", "0" * 64),
                           ("successful_events", 1), ("retired", False),
                           ("qemu_binary_sha256", "0" * 64)):
            x = copy.deepcopy(fixture)
            x[stage][key] = value
            cases.append(x)
        x = copy.deepcopy(fixture)
        x.pop(stage)
        cases.append(x)
    for key, value in (("trigger", "different"), ("classification", "successful-DMA"),
                       ("process_exit_code", 0), ("failed_process_retired", False),
                       ("hardware_error_observed", False),
                       ("stderr_sha256", ""),
                       ("qmp_and_qtest_connected", False),
                       ("guard_survival_proven", True),
                       ("actual_quest_claim", True),
                       ("guest_memory_integrity_claim", "intact"),
                       ("attempts", 2)):
        x = copy.deepcopy(fixture)
        x["fault"][key] = value
        cases.append(x)
    x = copy.deepcopy(fixture)
    x["private_firmware"] = "not-allowed"
    cases.append(x)
    x = copy.deepcopy(fixture)
    x["fault"]["unknown_status"] = "success"
    cases.append(x)
    for n, mutated in enumerate(cases):
        try:
            verify(mutated)
        except ValueError:
            pass
        else:
            raise AssertionError(f"false-protector-acceptance case {n}")
    print(f"VP_EDU2_ORACLE:PASS one positive/{len(cases)} refused faults")


def safe_positive(stage, out):
    """Reuse exact accepted VP-EDU1 control unmodified in a fresh QEMU process."""
    folder = out / f"positive-{stage}"
    base.run(folder)
    original = (folder / "receipt.json").read_bytes()
    receipt = json.loads(original)
    base.validate(receipt)
    dest = (folder / "qmp-destination.bin").read_bytes()
    if dest != base.PAYLOAD:
        raise AssertionError("independent QMP positive raw bytes invalid")
    return {
        "stage": stage,
        "receipt_sha256": base.sha(original),
        "qmp_destination_sha256": base.sha(dest),
        "successful_events": len(receipt["events"]),
        "retired": receipt["process"]["retired"],
        "qemu_binary_sha256": receipt["qemu_binary_sha256"]
    }


def fatal_oob(out):
    """One bounded QEMU child, one exact out-of-range EDU DMA actuation."""
    exe = shutil.which("qemu-system-aarch64")
    if not exe:
        raise RuntimeError("QEMU absent")
    with tempfile.TemporaryDirectory(prefix="quest3-vp-edu2-fault-") as work:
        scratch = Path(work)
        qtest_sock, qmp_sock = scratch / "qtest.sock", scratch / "qmp.sock"
        args = [
            exe, "-machine", "virt,highmem-ecam=off",
            "-cpu", "cortex-a57", "-m", "256M", "-accel", "tcg",
            "-nodefaults", "-display", "none", "-monitor", "none",
            "-serial", "none", "-nic", "none", "-S",
            "-device", "edu,id=edu0,addr=0x1,dma_mask=0xffffffffffffffff",
            "-qtest", f"unix:path={qtest_sock},server=on,wait=off",
            "-qmp", f"unix:path={qmp_sock},server=on,wait=off"]
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE)
        qt = qm = None
        original_stderr = b""
        exit_code = None
        connected = False
        try:
            qt, qm = base.QTest(qtest_sock), base.QMP(qmp_sock)
            connected = True
            if qm.cmd("query-status").get("running") is not False:
                raise AssertionError("fault process must begin paused")
            if qt.rd(base.PCI) != 0x11e81234:
                raise AssertionError("EDU identity not independently confirmed")
            qt.wr(base.PCI + 0x10, base.BAR)
            qt.cmd(f"writew {base.PCI + 4:#x} 0x6")
            if qt.rd(base.BAR) != 0x010000ed:
                raise AssertionError("fault-target EDU BAR not mapped")
            # Deliberately exceeds the documented 4096B internal EDU DMA
            # region by exactly one byte; never target outside this QEMU child.
            for register, value in ((0x80, 0x40000),
                                    (0x88, base.GUARD),
                                    (0x90, 4097), (0x98, 3)):
                qt.wr64(base.BAR + register, value)
            qm.cmd("cont")
            try:
                _, original_stderr = proc.communicate(timeout=6)
            except subprocess.TimeoutExpired as e:
                raise AssertionError("synthetic negative did not terminate") from e
            exit_code = proc.returncode
            (out / "fault-qtest.json").write_text(
                json.dumps(qt.trace, indent=2, sort_keys=True) + "\n")
            (out / "fault-qmp.json").write_text(
                json.dumps(qm.trace, indent=2, sort_keys=True) + "\n")
            if len(original_stderr) > 16000:
                raise AssertionError("unbounded fatal diagnostic")
            (out / "fault-stderr.txt").write_bytes(original_stderr)
            text = original_stderr.decode("utf-8", "replace")
            required = (
                ERROR,
                "0x0000000000040000-0x0000000000041000",
                "out of bounds"
            )
            if exit_code is None or exit_code == 0 or not all(
                    literal in text for literal in required):
                raise AssertionError("expected exact QEMU EDU hardware error not observed")
            return {
                "trigger": TRIGGER, "classification": FATAL_CLASS,
                "process_exit_code": exit_code,
                "failed_process_retired": proc.poll() is not None,
                "hardware_error_observed": True,
                "stderr_sha256": base.sha(original_stderr),
                "qmp_and_qtest_connected": connected,
                "guard_survival_proven": False,
                "actual_quest_claim": False,
                "guest_memory_integrity_claim": None,
                "attempts": 1
            }
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=4)
            if qt:
                qt.close()
            if qm:
                qm.close()
            if proc.stderr:
                proc.stderr.close()


def run(out):
    out.mkdir(parents=True, exist_ok=True)
    try:
        # Original positive verifier forks and retires its own synthetic QEMU.
        before = safe_positive("before", out)
        negative = fatal_oob(out)
        after = safe_positive("after", out)
        receipt = {
            "schema": SCHEMA, "scope": SCOPE, "before": before,
            "fault": negative, "after": after,
            "installed_qemu_binary_sha256": before["qemu_binary_sha256"]
        }
        verify(receipt)
        (out / "receipt.json").write_text(
            json.dumps(receipt, sort_keys=True, indent=2) + "\n")
        print("VP_EDU2_NATIVE_FAULT_ISOLATION:PASS")
        print(json.dumps({"stages": ["positive-before", "isolated-fatal", "positive-after"],
                          "same_qemu_binary": before["qemu_binary_sha256"] ==
                              after["qemu_binary_sha256"],
                          "fatal_exit": negative["process_exit_code"],
                          "no_guard_survival_claim": True}, sort_keys=True))
    except Exception as exc:
        (out / "first-failure.json").write_text(json.dumps({
            "classification": "UNACCEPTED",
            "failure_kind": type(exc).__name__,
            "detail": str(exc)[:1000]
        }, sort_keys=True, indent=2) + "\n")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("selftest", "run"))
    parser.add_argument("--out", type=Path, default=Path("out/quest3-vp-edu2"))
    arguments = parser.parse_args()
    if arguments.action == "selftest":
        selftest()
    else:
        run(arguments.out)


if __name__ == "__main__":
    main()
