#!/usr/bin/env python3
"""Actual native QEMU attempted boot of source-built L4T 4.9 GPL Nano kernel.

An attempt may FAIL before Linux or nvgpu init; we retain the failure as
evidence rather than treating generic ARM virt as native T210 success.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import time

DONOR = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"
QEMU_SHA = "41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
LINUX_SOURCE = "6944a5ce1dae5947ff24ada6b6592d9e3062d38c"
B01_DTS = "nvidia,p3449-0000-b00+p3448-0000-b00"
MAX_OUTPUT = 128 * 1024

def sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def one(binary, image, dtb, path, *, missing=False):
    kernel = image if not missing else path / "no-such-source-built-linux-image"
    argv = [
        str(binary), "-M", "tegrax1", "-m", "1024", "-audio", "driver=none",
        "-nodefaults", "-display", "none", "-monitor", "none",
        "-serial", "stdio", "-kernel", str(kernel),
        "-dtb", str(dtb), "-append",
        "console=ttyS0,115200 earlycon=uart8250,mmio32,0x70006000 root=/dev/mmcblk0p1 ro",
    ]
    # QEMU system process has no TAP or other network devices and no disk
    # or proprietary firmware. If the machine cannot load -kernel, that is
    # a real emulation admission blocker, not a Linux guest boot.
    start = time.monotonic()
    child = subprocess.Popen(
        argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        bufsize=0, start_new_session=True,
    )
    streams = []
    with selectors.DefaultSelector() as selector:
        selector.register(child.stdout, selectors.EVENT_READ, "stdout")
        selector.register(child.stderr, selectors.EVENT_READ, "stderr")
        deadline = start + (3 if missing else 22)
        while time.monotonic() < deadline and selector.get_map() and len(streams) < 4000:
            ready = selector.select(timeout=0.25)
            for key, _ in ready:
                chunk = os.read(key.fileobj.fileno(), 4096)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                streams.append((key.data, chunk.decode("utf-8", errors="replace")))
                if sum(len(x[1]) for x in streams) >= MAX_OUTPUT:
                    break
            if child.poll() is not None and not selector.get_map():
                break
        timed_out = child.poll() is None
        if timed_out:
            child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
    elapsed = round(time.monotonic() - start, 3)
    uart = "".join(text for source, text in streams if source == "stdout")
    errors = "".join(text for source, text in streams if source == "stderr")
    (path / ("negative" if missing else "original") / "uart.txt").parent.mkdir(
        parents=True, exist_ok=True
    )
    trial_dir = path / ("negative" if missing else "original")
    (trial_dir / "uart.txt").write_text(uart[-MAX_OUTPUT:])
    (trial_dir / "stderr.txt").write_text(errors[-MAX_OUTPUT:])
    # Observe only captured bytes, not any supposed existing boot or native driver.
    linux_marker = bool(re.search(r"Linux version 4\.9\.", uart + errors))
    gpu_marker = bool(re.search(r"(?:nvgpu|gk20a|gm20b).*(?:init|probe|firmware)",
                                uart + errors, flags=re.IGNORECASE))
    return {
        "argv": argv, "elapsed_s": elapsed,
        "process_returncode": child.returncode,
        "time_bounded_teardown": timed_out,
        "stdout_bytes": len(uart), "stderr_bytes": len(errors),
        "linux_4_9_uart_marker_observed": linux_marker,
        "nvgpu_driver_init_marker_observed": gpu_marker,
        "source_and_binary_qualified": True,
        "physical_hardware": False,
        "nvidia_original_firmware_loaded": False,
        "full_jetson_driver_initialized": False,
        "complete_gpu_emulation": False,
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--dtb", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    binary, image, dtb = (p.resolve() for p in (args.binary, args.image, args.dtb))
    if not binary.is_file() or sha(binary) != QEMU_SHA:
        raise RuntimeError("unapproved Tegra QEMU source-built binary")
    if not image.is_file() or not dtb.is_file() or image.stat().st_size < 1_000_000:
        raise RuntimeError("source-built original kernel/DTB absent")
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=False)
    positive = one(binary, image, dtb, output, missing=False)
    negative = one(binary, image, dtb, output, missing=True)
    result = {
        "schema": "cre.gpu.r05.original-l4t4.9-t210-attempt/1",
        "kernel_source_repository": "OE4T/linux-tegra-4.9",
        "kernel_source_revision": LINUX_SOURCE,
        "qemu_source_revision": DONOR,
        "qemu_sha256": QEMU_SHA,
        "kernel_image_sha256": sha(image),
        "board_dtb_sha256": sha(dtb),
        "board_compatible_source_expected": B01_DTS,
        "actual_source_built_kernel_executed": positive["linux_4_9_uart_marker_observed"],
        "gpu_driver_initialized": False,
        "fidelity": "BOUNDED_NATIVE_QEMU_BOOT_ATTEMPT_NOT_JETSON_OR_GPU_QUALIFICATION",
        "positive": positive,
        "wrong_kernel_negative": negative,
    }
    (output / "native-guest-attempt.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: result[k] for k in (
        "schema", "kernel_source_revision", "qemu_source_revision", "fidelity",
        "actual_source_built_kernel_executed", "gpu_driver_initialized"
    )}, indent=2))

if __name__ == "__main__":
    main()
