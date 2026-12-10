#!/usr/bin/env python3
"""Ordinary stock USB storage hotplug on one disposable, networkless Linux guest."""
import argparse
import json
import pathlib
import re
import socket
import subprocess
import tempfile
import time

from run import GUEST_INIT, build_initramfs, digest, parse_report, verdict

MEDIA = tuple(bytes.fromhex(digest(("VHE lifecycle media " + label).encode())) * 32768
              for label in ("A", "B"))
EXPECTED = tuple(digest(media) for media in MEDIA)
GUEST = GUEST_INIT.split("seen_presence=0\n", 1)[0] + r'''
phase=0
empty_samples=0
for attempt in $(seq 1 100); do
    interfaces=0
    for interface in /sys/bus/usb/devices/*/bInterfaceClass; do
        [ -f "$interface" ] || continue
        class=$(cat "$interface") || finish 'VHE_USB_STORAGE result=error stage=interface'
        [ "$class" = 08 ] && interfaces=$((interfaces + 1))
    done
    count=0
    disk=''
    for p in /sys/class/block/sd*; do
        [ -d "$p" ] || continue
        [ ! -e "$p/partition" ] || continue
        count=$((count + 1))
        disk="\${p##*/}"
    done
    node=0
    if [ "$count" = 1 ] && [ -b "/dev/$disk" ]; then node=1; fi
    state=$(sample_state "$count" "$interfaces" "$node")
    [ "$state" != unexpected ] || finish 'VHE_USB_STORAGE result=error stage=inventory'
    case "$phase:$state" in
        0:empty|2:empty|4:empty)
            empty_samples=$((empty_samples + 1))
            if [ "$empty_samples" -ge 2 ]; then
                echo "VHE_USB_STAGE stage=$phase result=absent hubs=$hubs observations=2"
                if [ "$phase" = 4 ]; then finish 'VHE_USB_STORAGE result=done'; fi
                phase=$((phase + 1))
                empty_samples=0
            fi;;
        1:ready|3:ready)
            path=$(readlink -f "/sys/class/block/$disk/device") || finish 'VHE_USB_STORAGE result=error stage=path'
            sectors=$(cat "/sys/class/block/$disk/size") || finish 'VHE_USB_STORAGE result=error stage=size'
            ro=$(cat "/sys/class/block/$disk/ro") || finish 'VHE_USB_STORAGE result=error stage=ro'
            checksum=$(sha256sum "/dev/$disk") || finish 'VHE_USB_STORAGE result=error stage=read'
            checksum="\${checksum%% *}"
            echo "VHE_USB_STAGE stage=$phase result=present disk=$disk sectors=$sectors ro=$ro sha256=$checksum path=$path hubs=$hubs interfaces=$interfaces"
            phase=$((phase + 1))
            empty_samples=0;;
        *) empty_samples=0;;
    esac
    sleep 1
done
finish 'VHE_USB_STORAGE result=error stage=timeout'
'''.replace(r"\${", "\u0024{")


def records(text):
    result = []
    for line in text.splitlines():
        if line.startswith("VHE_USB_STAGE "):
            row, count = parse_report("VHE_USB_STORAGE " + line[len("VHE_USB_STAGE "):])
            if count != 1 or not row:
                raise ValueError("invalid guest stage")
            index = len(result)
            if index >= 5 or row.pop("stage", None) != str(index):
                raise ValueError("invalid guest stage order")
            if index % 2:
                if not verdict(row, EXPECTED[index // 2]):
                    raise ValueError("guest data or device observation mismatch")
                if re.search(r"/usb[0-9]+/[0-9]+-1/", row["path"]) is None:
                    raise ValueError("guest did not report USB port 1")
            elif (set(row) != {"result", "hubs", "observations"}
                  or row["result"] != "absent" or row["observations"] != "2"
                  or re.fullmatch(r"[1-9][0-9]{0,2}", row["hubs"]) is None):
                raise ValueError("invalid empty observation")
            result.append(row)
    return result


class Monitor:
    """Fixed local fixture connection; no network or general command interface."""
    def __init__(self, path, trace):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(8)
        self.socket.connect(str(path))
        self.stream = self.socket.makefile("rb")
        self.trace = trace
        self.sequence = 0
        self.events = []
        if "QMP" not in self.receive():
            raise ValueError("missing QMP greeting")
        self.call("qmp_capabilities")

    def record(self, direction, value):
        self.trace.write(json.dumps({"direction": direction, "value": value}) + "\n")
        self.trace.flush()

    def receive(self):
        line = self.stream.readline()
        if not line:
            raise RuntimeError("local QMP ended")
        value = json.loads(line)
        self.record("receive", value)
        return value

    def call(self, name, args=None):
        self.sequence += 1
        message = {"execute": name, "id": self.sequence}
        if args is not None:
            message["arguments"] = args
        self.record("send", message)
        self.socket.sendall((json.dumps(message) + "\n").encode())
        while True:
            reply = self.receive()
            if "event" in reply:
                self.events.append(reply)
                continue
            if reply.get("id") != self.sequence or "return" not in reply:
                raise ValueError("local QMP request did not succeed")
            return reply["return"]

    def attach(self, label):
        self.call("device_add", {"driver": "usb-storage", "id": "fixture-" + label,
                                 "drive": "media-" + label, "bus": "xhci.0", "port": "1"})

    def detach(self, label):
        self.call("device_del", {"id": "fixture-" + label})
        deadline = time.monotonic() + 8
        while not any(e.get("event") == "DEVICE_DELETED" and
                      e.get("data", {}).get("device") == "fixture-" + label
                      for e in self.events):
            if time.monotonic() >= deadline:
                raise TimeoutError("local model removal not observed")
            message = self.receive()
            if "event" not in message:
                raise ValueError("unexpected local monitor response")
            self.events.append(message)

    def close(self):
        self.stream.close()
        self.socket.close()


def wait_for_stage(proc, serial, stage):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        text = serial.read_text(errors="replace")
        complete = text if text.endswith("\n") else text[:text.rfind("\n") + 1]
        rows = records(complete)
        terminal, n = parse_report(complete)
        code = proc.poll()
        if "VHE_USB_STORAGE result=error" in text or (n and (stage != 4 or n != 1 or terminal != {"result": "done"})):
            raise RuntimeError("invalid terminal guest observation")
        if code is not None and (stage != 4 or code != 0):
            raise RuntimeError("guest stopped before expected stage")
        if len(rows) == stage + 1:
            if code is None or (n == 1 and terminal == {"result": "done"}):
                return rows[-1]
        if len(rows) > stage + 1:
            raise ValueError("guest advanced beyond requested stage")
        if code is not None:
            # One final read reconciles output that became visible at exit.
            text = serial.read_text(errors="replace")
            complete = text if text.endswith("\n") else text[:text.rfind("\n") + 1]
            rows = records(complete)
            terminal, n = parse_report(complete)
            if stage == 4 and code == 0 and len(rows) == 5 and n == 1 and terminal == {"result": "done"} and "VHE_USB_STORAGE result=error" not in text:
                return rows[-1]
            raise RuntimeError("guest stopped before expected stage")
        time.sleep(0.1)
    raise TimeoutError("guest stage not observed")


def run(kernel, release, output):
    result = {"scope": "stock virtual USB storage guest lifecycle, synthetic read-only media",
              "status": "NOT_RUN", "stages": [], "exit_code": None, "forced_cleanup": False}
    with tempfile.TemporaryDirectory(prefix="vhe-lifecycle-") as directory:
        root = pathlib.Path(directory) / "root"
        root.mkdir()
        initrd = pathlib.Path(directory) / "initramfs.cpio"
        modules = build_initramfs(root, release, initrd, guest_init=GUEST)
        (output / "lifecycle-inputs.json").write_text(json.dumps({
            "kernel_release": release, "kernel_sha256": digest(kernel.read_bytes()),
            "initramfs_sha256": digest(initrd.read_bytes()), "modules": modules,
            "guest_init": GUEST, "expected_media_sha256": EXPECTED,
            "qemu": subprocess.check_output(["qemu-system-x86_64", "--version"], text=True)
        }, indent=2) + "\n")
        paths = []
        argv = ["qemu-system-x86_64", "-machine", "q35", "-accel", "tcg",
                "-m", "512", "-smp", "2", "-nodefaults", "-display", "none",
                "-serial", "stdio", "-monitor", "none", "-nic", "none",
                "-no-reboot", "-device", "qemu-xhci,id=xhci",
                "-kernel", str(kernel), "-initrd", str(initrd),
                "-append", "console=ttyS0 rdinit=/init quiet loglevel=3 panic=1"]
        for label, payload in zip(("a", "b"), MEDIA):
            path = pathlib.Path(directory) / (label + ".raw")
            path.write_bytes(payload)
            paths.append(path)
            argv += ["-drive", f"if=none,id=media-{label},format=raw,file={path},readonly=on"]
        qmp = pathlib.Path(directory) / "qmp"
        argv += ["-qmp", f"unix:{qmp},server=on,wait=off"]
        serial = output / "lifecycle.serial.log"
        proc = monitor = None
        with serial.open("wb") as log, (output / "lifecycle.stderr.txt").open("wb") as err, \
             (output / "lifecycle.qmp.jsonl").open("w") as trace:
            try:
                proc = subprocess.Popen(argv, stdout=log, stderr=err)
                deadline = time.monotonic() + 10
                while not qmp.exists():
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("local QEMU monitor not ready")
                    time.sleep(0.05)
                monitor = Monitor(qmp, trace)
                result["stages"].append(wait_for_stage(proc, serial, 0))
                for label, offset in (("a", 1), ("b", 3)):
                    monitor.attach(label)
                    result["stages"].append(wait_for_stage(proc, serial, offset))
                    monitor.detach(label)
                    result["stages"].append(wait_for_stage(proc, serial, offset + 1))
                result["exit_code"] = proc.wait(timeout=10)
                text = serial.read_text(errors="replace")
                done, count = parse_report(text)
                result["media_unchanged"] = [p.read_bytes() == m for p, m in zip(paths, MEDIA)]
                if (result["exit_code"] != 0 or count != 1 or done != {"result": "done"}
                        or records(text) != result["stages"] or not all(result["media_unchanged"])):
                    raise RuntimeError("final guest or media check failed")
                result["status"] = "PASS"
            except Exception as exc:
                result["status"] = "FAIL" if proc is not None else "NOT_RUN"
                result["error"] = type(exc).__name__ + ": " + str(exc)
            finally:
                if proc is not None and proc.poll() is None:
                    result["forced_cleanup"] = True
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=3)
                if proc is not None:
                    result["exit_code"] = proc.returncode
                if monitor is not None:
                    monitor.close()
                (output / "lifecycle-result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=pathlib.Path)
    parser.add_argument("--release", required=True)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args()
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    result = run(args.kernel.resolve(), args.release, output)
    print(json.dumps(result))
    return 0 if result["status"] == "PASS" and not result["forced_cleanup"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
