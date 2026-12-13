#!/usr/bin/env python3
"""Measure FIFO consumption and RAM effects on the pinned Tegra QEMU donor."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import tempfile


DONOR_REVISION = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"
DONOR_SHA256 = "41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
DRAM = 0x80000000
GPU = 0x57000000
RAMFC, PDB, PTE, FIFO, PUSHBUFFER, CONTROL, QMD, CODE, RESULT = (
    DRAM + offset for offset in (0x1000, 0x3000, 0x4000, 0x5000, 0x6000, 0x7000, 0x8000, 0x9000, 0xA000)
)
USERD_GET = GPU + 0x1000000 + 34 * 4
USERD_PUT = USERD_GET + 4
CONTROL_VALUE = 0xBEEFCAFE
SENTINEL = 0xD15CA4D0


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def fixture(signaling_method):
    # Keep the existing JFL R6 RAMFC and GMMU layout. Use distinct pages for
    # the semaphore control, descriptor, program bundle and result sentinel.
    words = {
        RAMFC + 18 * 4: 0x2000, RAMFC + 19 * 4: 1 << 16,
        RAMFC + 128 * 4: PDB, RAMFC + 129 * 4: 0,
        PDB: 0, PDB + 4: ((PTE >> 12) << 4) | 5,
        FIFO: 0x3000, CONTROL: 0,
        RESULT - 4: SENTINEL, RESULT: SENTINEL, RESULT + 4: SENTINEL,
    }
    for page, physical in enumerate((FIFO, PUSHBUFFER, CONTROL, QMD, CODE, RESULT), 2):
        words[PTE + page * 8] = ((physical >> 12) << 4) | 1
        words[PTE + page * 8 + 4] = 0
    # QMD 1.7, one group of one thread and program offset zero. The
    # instruction follows the standalone bundle's scheduling word.
    for offset in range(0, 256, 4):
        words[QMD + offset] = {48: 1, 52: 0x10001, 72: 0x10017, 76: 0x10001}.get(offset, 0)
    for offset, word in enumerate((0, 0, 0x00370201, 0x5C100000)):
        words[CODE + offset * 4] = word
    stream = (
        0x20014000, 0xB1C0,                      # Select Compute B on subchannel 2.
        0x20024582, 0, 0x6000,                   # Program region at GPU VA 0x6000.
        0x200140AD, 0x50, 0x80034000 | signaling_method,
        0x200406C0, 0, 0x4000, CONTROL_VALUE, 0, # Existing semaphore control.
        0xE0000000,
    )
    words[FIFO + 4] = len(stream) << 10
    for offset, word in enumerate(stream):
        words[PUSHBUFFER + offset * 4] = word
    return words


def run_trial(binary, method, path, *, words=None, expected_result=SENTINEL,
              label=None, fixture_mode=False, expected_markers=()):
    events = []
    argv = [str(binary), "-machine", "tegrax1", "-m", "1024", "-audio", "driver=none",
            "-nodefaults", "-display", "none", "-serial", "none", "-monitor", "none",
            "-S", "-qtest", "stdio"]
    label = label or f"pcas-{method:03x}"
    log = path / f"{label}-device.log"
    environment = os.environ.copy()
    environment.pop("CRE_GPU_COMPUTE_FIXTURE", None)
    if fixture_mode or expected_markers:
        argv.extend(("-d", "guest_errors", "-D", str(log)))
        if fixture_mode:
            environment["CRE_GPU_COMPUTE_FIXTURE"] = "1"
    with tempfile.TemporaryFile(mode="w+t") as errors:
        child = subprocess.Popen(argv, cwd=path, env=environment, stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=errors, text=True, bufsize=1)
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)

            def command(request):
                child.stdin.write(request + "\n")
                child.stdin.flush()
                require(selector.select(timeout=8), f"QTest timed out: {request}")
                response = child.stdout.readline().strip()
                events.append([request, response])
                return response

            def write(address, value):
                reply = command(f"writel 0x{address:08x} 0x{value:08x}")
                require(reply == "OK", f"unexpected QTest write reply: {reply!r}")

            def read(address):
                reply = command(f"readl 0x{address:08x}")
                match = re.fullmatch(r"OK 0x([0-9a-fA-F]{1,16})", reply)
                require(match is not None, f"unexpected QTest read reply: {reply!r}")
                value = int(match[1], 16)
                require(value <= 0xFFFFFFFF, f"QTest read exceeds 32 bits: {reply!r}")
                return value

            try:
                require(read(GPU) == 0x12B000A1, "unexpected GPU reset identity")
                for address, value in sorted((words if words is not None else fixture(method)).items()):
                    write(address, value)
                    require(read(address) == value, f"staging readback mismatch at {address:#x}")
                write(GPU + 0x800000, 0x80000000 | (RAMFC >> 12))
                write(USERD_PUT, 1)
                require(read(CONTROL) == 0 and read(RESULT) == SENTINEL,
                        "disabled BAR1 altered the control or result")
                write(USERD_PUT, 0)
                write(GPU + 0x2254, 0x10000000)
                write(USERD_PUT, 1)
                result_words = [read(RESULT + delta) for delta in (-4, 0, 4)]
                observed = {"control": read(CONTROL), "fifo_get": read(USERD_GET), "result_words": result_words}
                require(observed == {"control": CONTROL_VALUE, "fifo_get": 1,
                                     "result_words": [SENTINEL, expected_result, SENTINEL]},
                        f"unexpected enabled BAR1 outcome: {observed}")
                require(child.poll() is None, "QEMU exited before controlled teardown")
            finally:
                if child.poll() is None:
                    child.terminate()
                try:
                    # Leave stdin open while QEMU handles SIGTERM. Closing it
                    # concurrently also closes the stdio QTest channel.
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
                child.stdin.close()
                child.stdout.close()
                errors.seek(0)
                record = {"argv": argv, "method": method, "events": events, "exit": child.returncode,
                          "stderr_tail": errors.read()[-5000:]}
                (path / f"{label}-qtest.json").write_text(json.dumps(record, indent=2) + "\n")
    require(child.returncode == 0, f"unexpected QEMU terminal status: {child.returncode}")
    lines = record["stderr_tail"].splitlines()
    close = re.compile(r"\[I \+\d+\.\d+\] CLOSED")
    require(bool(lines) and close.fullmatch(lines[-1]) is not None
            and sum(close.fullmatch(line) is not None for line in lines) == 1,
            "missing or ambiguous QTest terminal closure")
    terminal_request, terminal_response = record["events"][-1]
    require(len(lines) >= 3
            and re.fullmatch(r"\[R \+\d+\.\d+\] " + re.escape(terminal_request), lines[-3]) is not None
            and re.fullmatch(r"\[S \+\d+\.\d+\] " + re.escape(terminal_response), lines[-2]) is not None,
            "raw and structured terminal QTest exchanges disagree")
    if log.is_file():
        prefix = "CRE_PCAS_FIXTURE event="
        observed["device_markers"] = [line.removeprefix(prefix) for line in log.read_text().splitlines()
                                      if line.startswith(prefix)]
        require(observed["device_markers"] == list(expected_markers),
                f"unexpected device markers: {observed['device_markers']}")
    else:
        require(not fixture_mode, "missing fixture device log")
    return observed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve()
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    require(digest == DONOR_SHA256, "incorrect pinned Tegra QEMU binary")
    output = args.output.resolve()
    output.mkdir()
    receipt = {"donor_revision": DONOR_REVISION, "donor_sha256": digest,
               "plain": run_trial(binary, 0x0AE, output), "signaling": run_trial(binary, 0x0AF, output)}
    (output / "pcas-baseline.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
