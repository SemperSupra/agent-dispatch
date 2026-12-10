#!/usr/bin/env python3
"""Compare delayed binding of an ordinary synthetic USB storage peripheral."""
import argparse
import concurrent.futures
import json
import pathlib
import re
import subprocess
import tempfile

from run import GUEST_INIT, build_initramfs, digest, parse_report, verdict


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("unexpected stock fixture source")
    return text.replace(old, new)


def guest_init(profile):
    if profile not in ("withheld", "delayed"):
        raise ValueError("unknown fixture profile")
    script = replace_once(GUEST_INIT, "seen_presence=0\n",
                          "seen_presence=0\npending_samples=0\ndriver_loaded=0\n")
    anchor = '    if [ "$state" = ready ]; then\n'
    sample = ('    echo "VHE_USB_SAMPLE attempt=$attempt disks=$count '
              'interfaces=$storage_count node=$node_ready state=$state"\n')
    load = """    if [ "$state" = pending ] && [ "$count" = 0 ] && [ "$storage_count" = 1 ]; then
        pending_samples=$((pending_samples + 1))
    fi
"""
    if profile == "delayed":
        load += """    if [ "$pending_samples" -ge 2 ] && [ "$driver_loaded" = 0 ]; then
        IFS= read -r module </deferred.list || finish 'VHE_USB_STORAGE result=error stage=deferred_list'
        insmod "$module" || finish 'VHE_USB_STORAGE result=error stage=deferred_load'
        driver_loaded=1
        echo "VHE_USB_DRIVER attempt=$attempt loaded=1"
    fi
"""
    return replace_once(script, anchor, sample + load + anchor)


SAMPLE = re.compile(r"VHE_USB_SAMPLE attempt=([0-9]+) disks=([01]) interfaces=([01]) node=([01]) state=(empty|pending|ready)")
LOAD = re.compile(r"VHE_USB_DRIVER attempt=([0-9]+) loaded=1")
STATES = {("0", "0", "0"): "empty", ("1", "1", "1"): "ready",
          ("0", "1", "0"): "pending", ("1", "0", "0"): "pending",
          ("1", "0", "1"): "pending", ("1", "1", "0"): "pending"}


def evaluate(profile, text, expected):
    samples, loads = [], []
    report, count = parse_report(text)
    for position, line in enumerate(text.splitlines()):
        if line.startswith("VHE_USB_SAMPLE "):
            match = SAMPLE.fullmatch(line)
            if match is None:
                return False, samples
            attempt, disks, interfaces, node, state = match.groups()
            if (int(attempt) != len(samples) + 1 or len(samples) >= 15 or
                    STATES.get((disks, interfaces, node)) != state):
                return False, samples
            samples.append({"attempt": int(attempt), "disks": int(disks),
                            "interfaces": int(interfaces), "node": int(node),
                            "state": state, "line": position})
        elif line.startswith("VHE_USB_DRIVER "):
            match = LOAD.fullmatch(line)
            if match is None:
                return False, samples
            loads.append((int(match.group(1)), position))
    report_lines = [i for i, line in enumerate(text.splitlines())
                    if line.startswith("VHE_USB_STORAGE ")]
    if count != 1 or not samples or report_lines[0] <= samples[-1]["line"]:
        return False, samples
    pending = [s for s in samples if s["state"] == "pending" and
               s["disks"] == 0 and s["interfaces"] == 1 and s["node"] == 0]
    if profile == "withheld":
        ok = (not loads and len(samples) == 15 and len(pending) >= 2
              and all(s["disks"] == 0 and s["node"] == 0 for s in samples)
              and set(report) == {"result", "hubs", "observations", "seen_presence"}
              and report["result"] == "incomplete" and report["observations"] == "15"
              and report["seen_presence"] == "1"
              and re.fullmatch(r"[1-9][0-9]{0,2}", report["hubs"]) is not None
              and not verdict(report, None))
        return ok, samples
    if profile == "delayed" and len(loads) == 1:
        load_attempt, load_line = loads[0]
        before = [s for s in pending if s["line"] < load_line]
        observed_before = [s for s in samples if s["line"] < load_line]
        # The producer loads on its second qualifying pending observation.
        # It terminates on the first ready observation.
        ok = (len(before) == 2 and before[-1]["attempt"] == load_attempt
              and observed_before[-1] == before[-1]
              and not any(s["state"] == "ready" for s in samples[:-1])
              and samples[-1]["state"] == "ready" and samples[-1]["line"] > load_line
              and report_lines[0] > load_line and verdict(report, expected))
        return ok, samples
    return False, samples


def run_profile(profile, kernel, release, payload, output):
    with tempfile.TemporaryDirectory(prefix="vhe-readiness-") as directory:
        root = pathlib.Path(directory) / "root"
        root.mkdir()
        initrd = pathlib.Path(directory) / "initramfs.cpio"
        init = guest_init(profile)
        modules = build_initramfs(root, release, initrd, guest_init=init, defer_storage=True)
        media = pathlib.Path(directory) / "media.raw"
        media.write_bytes(payload)
        expected = digest(payload)
        argv = ["qemu-system-x86_64", "-machine", "q35", "-accel", "tcg",
                "-m", "512", "-smp", "2", "-nodefaults", "-display", "none",
                "-serial", "stdio", "-monitor", "none", "-nic", "none",
                "-no-reboot", "-device", "qemu-xhci,id=xhci",
                "-kernel", str(kernel), "-initrd", str(initrd),
                "-append", "console=ttyS0 rdinit=/init quiet loglevel=3 panic=1",
                "-drive", f"if=none,id=stick,format=raw,file={media},readonly=on",
                "-device", "usb-storage,bus=xhci.0,port=1,drive=stick"]
        provenance = {"profile": profile, "kernel_release": release,
                      "kernel_sha256": digest(kernel.read_bytes()),
                      "initramfs_sha256": digest(initrd.read_bytes()),
                      "guest_init": init, "modules": modules,
                      "early_modules": (root / "modules.list").read_text(),
                      "deferred_modules": (root / "deferred.list").read_text(),
                      "expected_media_sha256": expected,
                      "qemu": subprocess.check_output(["qemu-system-x86_64", "--version"], text=True)}
        (output / (profile + ".inputs.json")).write_text(json.dumps(provenance, indent=2) + "\n")
        logpath = output / (profile + ".serial.log")
        with logpath.open("wb") as log:
            try:
                code = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT,
                                      timeout=90, check=False).returncode
            except subprocess.TimeoutExpired:
                code = None
        raw = logpath.read_text(errors="replace")
        valid, samples = evaluate(profile, raw, expected)
        report, count = parse_report(raw)
        unchanged = media.read_bytes() == payload
        result = {"profile": profile, "status": "PASS" if code == 0 and valid and unchanged else "FAIL",
                  "exit_code": code, "report": report, "report_count": count,
                  "samples": samples, "media_unchanged": unchanged,
                  "expected_sha256": expected}
        (output / (profile + ".json")).write_text(json.dumps(result, indent=2) + "\n")
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=pathlib.Path)
    parser.add_argument("--release", required=True)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args()
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    payload = bytes.fromhex(digest(b"VHE ordinary readiness media")) * 32768
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda p: run_profile(p, args.kernel.resolve(),
                                                       args.release, payload, output),
                                ("withheld", "delayed")))
    good = all(result["status"] == "PASS" for result in results)
    summary = {"scope": "stock synthetic USB storage driver readiness; no guest hotplug",
               "cases": results, "status": "PASS" if good else "FAIL"}
    (output / "readiness-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary))
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())
