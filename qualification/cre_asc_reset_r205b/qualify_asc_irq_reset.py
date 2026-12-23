#!/usr/bin/env python3
"""Real QEMU TCG MIPS CP0 Cause witness on original synthetic guest.

Build against exact R203 public fixture + compose_asc_irq.py.  No board
firmware, target register map, exception handler or physical parity claim.
"""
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

PIN = "698104725efad4b29079d857dfdebbd804e34c99"
PASS_BYTES = b"ABCP"
BASE = 0xbe00  # KSEG1 uncached alias of synthetic ASC at 0x1e000000
CLC, MASK, PENDING, TBUF = 0, 0xf4, 0xf8, 0x23
IP2 = 1 << 10


def require(condition, label):
    if not condition:
        raise ValueError(label)


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def guest_bios(path):
    """Emit bounded source-known MIPS32 BIOS.  Success byte P is reachable
    only after all CP0 Cause and MMIO state checks; any failure hangs before P.
    The CPU remains running at a loop with IP2 high for QMP machine reset.
    """
    w = [0x3c080000 | BASE]  # lui t0,0xbe00
    checks = []
    fixups = []

    def step(label):
        checks.append(label)

    def branch_fail(op, rs, rt):
        fixups.append(len(w))
        w.extend([(op << 26) | (rs << 21) | (rt << 16), 0])

    def set_t2(value):
        w.append(0x240a0000 | value)

    def write_word(off, value):
        set_t2(value)
        w.extend([0xad0a0000 | off, 0x0000000f])  # sw; sync

    def tx(value):
        set_t2(value)
        w.extend([0xa10a0000 | TBUF, 0x0000000f])  # sb; sync

    def reg(off, value, label):
        set_t2(value)
        w.extend([0x8d090000 | off, 0])  # lw t1; nop
        branch_fail(5, 9, 10)  # bne t1,t2,fail
        step(label)

    def irq(high, label):
        # mfc0 t3,$13 (Cause), EHB, andi t3,t3,IP2.
        # Only the actual MIPS CPU CP0 input state is observed.
        w.extend([0x400b6800, 0x000000c0, 0x316b0000 | IP2])
        branch_fail(4 if high else 5, 11, 0)
        step(label)

    irq(False, "reset_ip2_low")
    reg(CLC, 0x100, "reset_clock_enabled")
    reg(MASK, 0, "reset_mask_clear")
    reg(PENDING, 0, "reset_pending_clear")

    tx(ord("A"))
    reg(PENDING, 1, "masked_tx_latched")
    irq(False, "masked_tx_no_irq")
    write_word(MASK, 1)
    irq(True, "unmask_existing_pending")
    write_word(MASK, 0)
    irq(False, "remask_deassert")
    reg(PENDING, 1, "remask_preserves_pending")
    write_word(MASK, 1)
    irq(True, "reunmask_reassert")
    write_word(CLC, 0)
    irq(False, "clock_gate_deassert")
    reg(PENDING, 1, "clock_gate_preserves_pending")
    write_word(CLC, 0x100)
    irq(True, "clock_ungate_reassert")
    write_word(PENDING, 1)
    irq(False, "w1c_deassert")
    reg(PENDING, 0, "w1c_clears_pending")
    tx(ord("B"))
    irq(True, "new_unmasked_tx_assert")
    write_word(MASK, 0)
    irq(False, "new_mask_deassert")
    tx(ord("C"))
    irq(False, "another_masked_tx_no_irq")
    write_word(MASK, 1)
    irq(True, "pending_reassert_before_reset")
    tx(ord("P"))  # Final reachable witness; leaves IP2 asserted.
    w.extend([0x1000ffff, 0])  # Success loop; no IRQ exception enabled.
    fail = len(w)
    w.extend([0x1000ffff, 0])
    for i in fixups:
        dist = fail - i - 1
        require(0 < dist < (1 << 15), "branch bounds")
        w[i] |= dist
    path.write_bytes(struct.pack(">" + "I" * len(w), *w))
    return checks


def wait_for(predicate, proc, seconds=15):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if predicate():
            return
        if proc.poll() is not None:
            raise RuntimeError("qemu exited")
        time.sleep(0.025)
    raise TimeoutError("bounded witness unavailable")


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def witness(qemu, root):
    bios, serial, log, qmp = (root / n for n in ("guest.bin", "serial.bin", "guest.log", "qmp.sock"))
    checks = guest_bios(bios)
    stage = "launch"
    proc = subprocess.Popen([str(qemu), "-machine", "cre-asc-lab", "-cpu", "24Kf",
                             "-m", "32", "-nodefaults", "-display", "none",
                             "-monitor", "none", "-serial", "none", "-nic", "none",
                             "-bios", str(bios), "-chardev", f"file,id=creasc,path={serial}",
                             "-accel", "tcg", "-qmp", f"unix:{qmp},server=on,wait=off",
                             "-D", str(log), "-d", "guest_errors"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    result = {"guestSha256": sha(bios), "guestAssertions": checks, "guestAssertionCountPerBoot": len(checks)}
    try:
        stage = "qmp-ready"
        wait_for(qmp.exists, proc)
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(8)
            sock.connect(str(qmp))
            f = sock.makefile("rwb", buffering=0)
            require("QMP" in json.loads(f.readline(65537)), "QMP greeting")

            def cmd(name, arguments=None):
                req = {"execute": name, "id": name}
                if arguments is not None:
                    req["arguments"] = arguments
                f.write((json.dumps(req) + "\n").encode())
                for _ in range(32):
                    reply = json.loads(f.readline(65537))
                    if reply.get("id") == name:
                        require("return" in reply, name)
                        return reply["return"]
                raise ValueError("QMP reply absent")

            def cpu_snapshot():
                status = cmd("query-status").get("status")
                raw = cmd("human-monitor-command", {"command-line": "info registers"})
                require(isinstance(raw, str), "HMP registers response")
                pc = re.search(r"\bpc=0x([0-9a-fA-F]+)", raw)
                cp0 = re.search(r"CP0 Status\s+0x([0-9a-fA-F]+)\s+Cause\s+0x([0-9a-fA-F]+)", raw)
                require(pc is not None and cp0 is not None, "MIPS register observation")
                return {"runstate": status, "pc": pc.group(1).lower(),
                        "cp0Status": cp0.group(1).lower(), "cp0Cause": cp0.group(2).lower(),
                        "ip2": bool(int(cp0.group(2), 16) & IP2)}

            cmd("qmp_capabilities")
            stage = "first_boot"
            wait_for(lambda: serial.exists() and serial.read_bytes() == PASS_BYTES, proc)
            result["firstBootGuestCP0Witness"] = True
            stage = "pause_before_reset"
            cmd("stop")
            result["beforeResetCpu"] = cpu_snapshot()
            require(result["beforeResetCpu"]["runstate"] == "paused" and
                    result["beforeResetCpu"]["ip2"], "pending IRQ before reset")
            stage = "system_reset"
            f.write(b'{"execute":"system_reset","id":"asc-reset"}\n')
            reset_event = False
            reset_reply = False
            for _ in range(32):
                reply = json.loads(f.readline(65537))
                if reply.get("event") == "RESET":
                    reset_event = True
                if reply.get("id") == "asc-reset":
                    require("return" in reply, "system_reset")
                    reset_reply = True
                if reset_event and reset_reply:
                    break
            require(reset_event and reset_reply, "QMP RESET receipt")
            result["resetEvent"] = reset_event
            stage = "observe_reset_cpu"
            result["afterResetCpu"] = cpu_snapshot()
            require(result["afterResetCpu"]["runstate"] == "paused", "reset preserves paused state")
            require(int(result["afterResetCpu"]["pc"], 16) & 0xffffffff == 0xbfc00000,
                    "CPU reset vector not observed")
            require(not result["afterResetCpu"]["ip2"], "CPU reset IP2 remains asserted")
            cmd("cont")
            stage = "second_boot"
            wait_for(lambda: serial.exists() and serial.read_bytes() == PASS_BYTES * 2, proc)
            result["rebootGuestCP0Witness"] = True
            cmd("stop")
            result["afterRebootCpu"] = cpu_snapshot()
            require(result["afterRebootCpu"]["runstate"] == "paused" and
                    result["afterRebootCpu"]["ip2"], "IRQ reassertion after reboot")
            cmd("cont")
            result["guestAliveAfterWitness"] = proc.poll() is None
            f.close()
    except (OSError, ValueError, TimeoutError, RuntimeError) as exc:
        result.update({"failureClass": type(exc).__name__, "stage": stage})
    finally:
        stop(proc)
        stderr = proc.stderr.read()
        proc.stderr.close()
    result["launcherRetired"] = proc.poll() is not None
    data = serial.read_bytes() if serial.exists() else b""
    result["serialHex"] = data[:32].hex()
    result["stderrSha256"] = hashlib.sha256(stderr).hexdigest()
    result["unexpectedRejections"] = (log.read_text(errors="replace").count("CRE_ASC_REFUSED_")
                                      if log.exists() else -1)
    result["pass"] = (not result.get("failureClass") and data == PASS_BYTES * 2 and
                      all(result.get(k) is True for k in ("firstBootGuestCP0Witness", "resetEvent",
                                                          "rebootGuestCP0Witness", "guestAliveAfterWitness",
                                                          "launcherRetired")) and result["unexpectedRejections"] == 0)
    return result


def main():
    qemu, out, source = Path(sys.argv[1]).resolve(), Path(sys.argv[2]), sys.argv[3]
    require(re.fullmatch(r"[0-9a-f]{40}", source), "source pin")
    result = {"schemaVersion": 1, "experiment": "cre-asc-irq-native/v2-paused-reset", "sourceSha": source,
              "upstreamQemuSha": PIN, "qemuSha256": sha(qemu), "qualification": "NOT_QUALIFIED",
              "scope": "SYNTHETIC_GUEST_VISIBLE_CP0_IP2", "targetBoardBoot": False,
              "physicalParity": False, "mutationAuthority": "NONE",
              "interruptExceptionHandlerQualified": False, "actualSyntheticIRQDelivery": False}
    try:
        with tempfile.TemporaryDirectory(prefix="asc-irq-") as tmp:
            result["tcg"] = witness(qemu, Path(tmp))
        if result["tcg"]["pass"]:
            result["actualSyntheticIRQDelivery"] = True
            result["qualification"] = "PASS_SCOPED_SYNTHETIC"
    except (OSError, ValueError, TimeoutError, RuntimeError, subprocess.SubprocessError) as exc:
        result["failureClass"] = type(exc).__name__
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(result["qualification"])
    return 0 if result["qualification"] == "PASS_SCOPED_SYNTHETIC" else 2


if __name__ == "__main__":
    raise SystemExit(main())
