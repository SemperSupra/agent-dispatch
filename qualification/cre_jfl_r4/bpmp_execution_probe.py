#!/usr/bin/env python3
"""Evaluate original synthetic ARM7 BPMP code on pinned public Tegra X1 QEMU.

No vendor firmware, security keys, physical board access, flash or fuse writes.
A stopped-CPU negative control must not contain the post-execution marker.
"""
import hashlib
import json
import pathlib
import re
import selectors
import subprocess
import sys
import time

QEMU = pathlib.Path("replay/tegra-qemu-system-aarch64")
FIRMWARE = pathlib.Path("firmware/bpmp-witness.bin")
MARKER_ADDRESS = 0x40011000
MARKER_VALUE = 0x4A464C31
QEMU_SHA = "41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
FW_SHA = "ede0b705857c4a6ff7c360377d2ad88f9f706a04aefdd11dc0dfd4662a1146fd"
OUT = pathlib.Path("out")

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def attempt(stopped):
    cmd = [str(QEMU), "-machine", "tegrax1", "-m", "1024",
           "-bootloader", str(FIRMWARE), "-audio", "driver=none",
           "-nodefaults", "-display", "none", "-monitor", "none",
           "-serial", "none", "-no-reboot"]
    if stopped:
        cmd.append("-S")
    cmd.extend(["-qtest", "stdio"])
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, bufsize=1)
    observed, lines, error = [], [], None
    state = None
    started = time.monotonic()
    try:
        for i in range(40):
            if proc.poll() is not None:
                raise RuntimeError(f"QEMU exited early: rc={proc.returncode}")
            request = f"readl 0x{MARKER_ADDRESS:08x}"
            proc.stdin.write(request + "\n")
            proc.stdin.flush()
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                if not sel.select(timeout=3):
                    raise RuntimeError("No QTEST response within 3 seconds")
            raw = proc.stdout.readline()
            lines.append(repr(raw))
            if raw == "":
                raise RuntimeError(f"QTEST EOF rc={proc.poll()}")
            match = re.match(r"^OK\s+0x([0-9a-fA-F]+)", raw.strip())
            if match is None:
                raise RuntimeError(f"Unrecognized QTEST reply: {raw[:160]!r}")
            word = int(match.group(1), 16)
            observed.append(f"0x{word:08x}")
            if stopped:
                break
            if word == MARKER_VALUE:
                break
            time.sleep(0.05)
    except Exception as exc:
        error = str(exc)
    finally:
        state = proc.poll()
        if state is None:
            proc.terminate()
        try:
            _, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, stderr = proc.communicate(timeout=5)
    return {
        "mode": "stopped_negative" if stopped else "running_positive",
        "argv": cmd, "observations": observed, "raw_lines": lines[-10:],
        "elapsed_seconds": round(time.monotonic() - started, 3),
        "error": error, "prior_exit": state,
        "final_exit": proc.returncode, "stderr_tail": stderr[-2000:]
    }

def main():
    OUT.mkdir(exist_ok=True)
    if digest(QEMU) != QEMU_SHA:
        raise RuntimeError("Pinned QEMU executable digest mismatch")
    if digest(FIRMWARE) != FW_SHA:
        raise RuntimeError("Original synthetic firmware digest mismatch")
    negative = attempt(stopped=True)
    positive = attempt(stopped=False)
    neg_ok = bool(negative["observations"]) and int(negative["observations"][0], 16) != MARKER_VALUE and negative["error"] is None
    pos_ok = any(int(x,16)==MARKER_VALUE for x in positive["observations"]) and positive["error"] is None
    report = {
        "schema": "cre.jfl.synthetic-bpmp-execution/1",
        "emulator": "yellows8/tegra_qemu tegrax1 QEMU 9.2.0 fork",
        "donor_commit": "1e835d58bbf9ad818047ceba2257f1dcbda3911b",
        "source_binary_artifact": 15339185789,
        "source_firmware_artifact": 15338671382,
        "qemu_sha256": QEMU_SHA, "firmware_sha256": FW_SHA,
        "load_address": "0x40010000",
        "marker_address": f"0x{MARKER_ADDRESS:08x}",
        "expected_marker": f"0x{MARKER_VALUE:08x}",
        "negative_stopped_cpu": negative,
        "positive_running_cpu": positive,
        "fidelity": "F2_SYNTHETIC_BPMP_INSTRUCTIONS_EXECUTED" if neg_ok and pos_ok else "F1_NATIVE_QEMU_MODEL_NO_BPMP_EXECUTION_PROOF",
        "original_nvidia_firmware_executed": False,
        "physical_jetson_validated": False,
        "pass": neg_ok and pos_ok
    }
    (OUT/"verdict.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"pass":report["pass"],"fidelity":report["fidelity"],
                      "negative":negative["observations"],"positive":positive["observations"],
                      "positive_error":positive["error"],"negative_error":negative["error"],
                      "stderr_tail":positive["stderr_tail"]},indent=2))
    if not report["pass"]:
        sys.exit(1)

if __name__=="__main__":
    main()
