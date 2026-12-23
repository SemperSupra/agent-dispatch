#!/usr/bin/env python3
"""Paired serial/concurrent timing of two isolated generic read-only QEMU guests."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import random
import resource
import subprocess
import time

CASES = ("positive", "negative")
MODES = ("serial", "parallel")
BLOCKS = 6

def require(ok, why):
    if not ok:
        raise RuntimeError(why)

def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def cpu():
    x = resource.getrusage(resource.RUSAGE_CHILDREN)
    return x.ru_utime, x.ru_stime

def order(slot):
    result = [MODES, MODES[::-1]] * (BLOCKS // 2)
    random.Random(20261223 + slot).shuffle(result)
    return result

def read_if(path):
    p = Path(path)
    return p.read_text().strip() if p.is_file() else "UNKNOWN"

def census():
    return {
        "architecture": platform.machine(), "logical_cpu_count": os.cpu_count(),
        "affinity_cpu_count": len(os.sched_getaffinity(0)),
        "cpu_max": read_if("/sys/fs/cgroup/cpu.max"),
        "memory_max": read_if("/sys/fs/cgroup/memory.max"),
        "os_release": platform.release(),
        "qemu": subprocess.check_output(["qemu-system-arm", "--version"], text=True).splitlines()[0],
        "cross_cc": subprocess.check_output(["arm-linux-gnueabihf-gcc", "--version"], text=True).splitlines()[0],
    }

def command(root, case):
    return ["qemu-system-arm", "-M", "virt,gic-version=2", "-cpu", "cortex-a15",
            "-accel", "tcg", "-m", "256", "-display", "none", "-monitor", "none",
            "-serial", "stdio", "-no-reboot", "-nic", "none",
            "-kernel", str(root / "linux/arch/arm/boot/zImage"),
            "-initrd", str(root / "initramfs.cpio.gz"),
            "-append", "console=ttyAMA0 rdinit=/init panic=1",
            "-drive", f"if=pflash,unit=1,format=raw,readonly=on,file={root / (case+'.raw')}"]

def run_round(root, out, checker, expected, block, mode, warmup):
    name = f"{'warmup' if warmup else 'block-'+str(block)}-{mode}"
    paths = {case: out / f"{name}-{case}.log" for case in CASES}
    require({c: sha(root/(c+".raw")) for c in CASES} == expected, "initial backing digest")
    children = {}
    files = {}
    before = cpu()
    start = time.monotonic_ns()
    try:
        for case in CASES:
            files[case] = paths[case].open("wb")
            children[case] = subprocess.Popen(command(root, case), stdout=files[case], stderr=subprocess.STDOUT)
            if mode == "serial":
                require(children[case].wait(timeout=120) == 0, f"{name} {case} QEMU")
        if mode == "parallel":
            deadline = time.monotonic() + 120
            for case in CASES:
                require(children[case].wait(timeout=max(0.1, deadline-time.monotonic())) == 0,
                        f"{name} {case} QEMU")
        elapsed = (time.monotonic_ns() - start) / 1e9
        after = cpu()
    finally:
        for child in children.values():
            if child.poll() is None:
                child.kill()
                child.wait()
        for f in files.values():
            f.close()
    for case in CASES:
        serial = paths[case].read_text(errors="replace")
        require("Concatenating MTD devices:" in serial, f"{name} {case} geometry")
        checker.validate(serial.splitlines(), case == "positive")
    require({c: sha(root/(c+".raw")) for c in CASES} == expected, "final backing digest")
    return {"block": block, "mode": mode, "warmup": warmup, "wall_seconds": elapsed,
            "child_user_seconds": after[0]-before[0], "child_system_seconds": after[1]-before[1],
            "cases": {"positive": "PASS_SCOPED", "negative": "PASS_EXPECTED_NEGATIVE"},
            "serial_log_sha256": {c: sha(paths[c]) for c in CASES}}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("slot", type=int, choices=range(4))
    args = parser.parse_args()
    root = args.reference.resolve()
    out = root / "doe"
    out.mkdir(exist_ok=False)
    spec = importlib.util.spec_from_file_location("reference_checker", Path(__file__).resolve().parents[1] / "arm_nor_reference/check.py")
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    expected = {case: checker.expected_hash(marker) for case, marker, _ in checker.CASES}
    result = {"schema": "generic-nor-serial-parallel-doe/v1", "slot": args.slot,
              "seed": 20261223+args.slot, "census": census(),
              "kernel_source": (root/"kernel-ref.log").read_text().strip(),
              "image_sha256": {p: sha(root/p) for p in ("linux/arch/arm/boot/zImage", "linux/.config", "initramfs.cpio.gz")},
              "backing_sha256": expected, "planned_order": order(args.slot), "rounds": []}
    target = out/"measurements.json"
    def save():
        target.write_text(json.dumps(result, indent=2)+"\n")
    save()
    for mode in MODES:
        result["rounds"].append(run_round(root,out,checker,expected,-1,mode,True))
        save()
    for block, pair in enumerate(order(args.slot)):
        for mode in pair:
            row = run_round(root,out,checker,expected,block,mode,False)
            result["rounds"].append(row)
            save()
            print(f"DOE_ROUND slot={args.slot} block={block} mode={mode} wall={row['wall_seconds']:.6f}", flush=True)
    require(len(result["rounds"]) == 14, "complete blocks")
    print("DOE_CELL_COMPLETE", args.slot, flush=True)

if __name__ == "__main__":
    main()
