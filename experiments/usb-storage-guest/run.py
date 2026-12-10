#!/usr/bin/env python3
"""Boot a disposable Linux guest with ordinary synthetic USB media."""
import argparse
import concurrent.futures
import hashlib
import json
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile

GUEST_INIT = """#!/bin/sh
export PATH=/bin
mount -t devtmpfs devtmpfs /dev || exit 1
exec </dev/console >/dev/console 2>&1
finish() {
    echo "$1"
    poweroff -f
    while :; do sleep 1; done
}
# Narrow, ordinary storage fixture: an enumerated but unready disk is not absent.
sample_state() {
    case "$1:$2:$3" in
        0:0:0) echo empty;;
        1:1:1) echo ready;;
        0:1:0|1:0:0|1:0:1|1:1:0) echo pending;;
        *) echo unexpected;;
    esac
}
absence_state() {
    case "$1" in
        0) echo absent;;
        1) echo incomplete;;
        *) echo error;;
    esac
}
mount -t proc proc /proc || finish 'VHE_USB_STORAGE result=error stage=proc'
mount -t sysfs sysfs /sys || finish 'VHE_USB_STORAGE result=error stage=sysfs'
while IFS= read -r module; do
    [ -n "$module" ] || continue
    insmod "$module" || finish 'VHE_USB_STORAGE result=error stage=module'
done </modules.list
hubs=0
for h in /sys/bus/usb/devices/usb*; do
    [ -d "$h" ] && hubs=$((hubs + 1))
done
[ "$hubs" -gt 0 ] || finish 'VHE_USB_STORAGE result=error stage=controller'
seen_presence=0
for attempt in $(seq 1 15); do
    storage_count=0
    for interface in /sys/bus/usb/devices/*/bInterfaceClass; do
        [ -f "$interface" ] || continue
        class=$(cat "$interface") || finish 'VHE_USB_STORAGE result=error stage=interface'
        [ "$class" = 08 ] && storage_count=$((storage_count + 1))
    done
    count=0
    disk=''
    for p in /sys/class/block/sd*; do
        [ -d "$p" ] || continue
        [ ! -e "$p/partition" ] || continue
        count=$((count + 1))
        disk="${p##*/}"
    done
    node_ready=0
    if [ "$count" -eq 1 ] && [ -b "/dev/$disk" ]; then
        node_ready=1
    fi
    state=$(sample_state "$count" "$storage_count" "$node_ready")
    case "$state" in
        empty) ;;
        pending|ready) seen_presence=1;;
        *) finish 'VHE_USB_STORAGE result=error stage=unexpected_inventory';;
    esac
    if [ "$state" = ready ]; then
        path=$(readlink -f "/sys/class/block/$disk/device") || finish 'VHE_USB_STORAGE result=error stage=path'
        case "$path" in
            */usb[0-9]*/*) ;;
            *) finish 'VHE_USB_STORAGE result=error stage=non_usb_disk';;
        esac
        sectors=$(cat "/sys/class/block/$disk/size") || finish 'VHE_USB_STORAGE result=error stage=size'
        ro=$(cat "/sys/class/block/$disk/ro") || finish 'VHE_USB_STORAGE result=error stage=ro'
        checksum=$(sha256sum "/dev/$disk") || finish 'VHE_USB_STORAGE result=error stage=read'
        checksum="${checksum%% *}"
        finish "VHE_USB_STORAGE result=present disk=$disk sectors=$sectors ro=$ro sha256=$checksum path=$path hubs=$hubs interfaces=$storage_count"
    fi
    sleep 1
done
finish "VHE_USB_STORAGE result=$(absence_state "$seen_presence") hubs=$hubs observations=15 seen_presence=$seen_presence"
"""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build_initramfs(root, release, output, guest_init=GUEST_INIT, defer_storage=False):
    for name in ("bin", "dev", "proc", "sys", "modules"):
        (root / name).mkdir()
    shutil.copyfile(shutil.which("busybox"), root / "bin/busybox")
    (root / "bin/busybox").chmod(0o755)
    for app in ("sh", "mount", "insmod", "cat", "seq", "sleep",
                "readlink", "sha256sum", "poweroff"):
        (root / "bin" / app).symlink_to("busybox")
    init = root / "init"
    init.write_text(guest_init)
    init.chmod(0o755)
    seen = set()
    modules = []
    deferred = []
    provenance = []
    for name in ("xhci_pci", "usb_storage", "sd_mod"):
        lines = subprocess.check_output(
            ["modprobe", "--set-version", release, "--show-depends", name],
            text=True).splitlines()
        for line in lines:
            if line.startswith("builtin "):
                continue
            fields = line.split()
            if len(fields) != 2 or fields[0] != "insmod":
                raise RuntimeError("unsupported dependency entry: " + line)
            path = pathlib.Path(fields[1])
            if path in seen:
                continue
            seen.add(path)
            raw = path.read_bytes()
            if path.suffix in (".zst", ".xz", ".gz"):
                tool = {".zst": "zstd", ".xz": "xz", ".gz": "gzip"}[path.suffix]
                decoded = subprocess.check_output([tool, "-dc", str(path)])
            else:
                decoded = raw
            dest = "/modules/" + str(len(modules) + len(deferred)) + ".ko"
            (root / dest.lstrip("/")).write_bytes(decoded)
            if defer_storage and path.name.split(".ko", 1)[0].replace("_", "-") == "usb-storage":
                deferred.append(dest)
            else:
                modules.append(dest)
            provenance.append({"source": str(path), "sha256": digest(raw),
                               "decoded_sha256": digest(decoded), "guest_path": dest})
    (root / "modules.list").write_text("".join(p + "\n" for p in modules))
    if defer_storage:
        if len(deferred) != 1:
            raise RuntimeError("readiness fixture requires one loadable USB storage driver")
        (root / "deferred.list").write_text(deferred[0] + "\n")
    # Standard newc archive with the initial console device; no host mknod.
    with output.open("wb") as stream:
        index = 0

        def entry(name, mode, data, rmajor=0, rminor=0):
            nonlocal index
            index += 1
            label = name.encode() + b"\0"
            header = [index, mode, 0, 0, 1, 0, len(data), 0, 0,
                      rmajor, rminor, len(label), 0]
            stream.write(b"070701" + "".join(f"{n:08x}" for n in header).encode())
            stream.write(label)
            stream.write(b"\0" * ((-stream.tell()) % 4))
            stream.write(data)
            stream.write(b"\0" * ((-stream.tell()) % 4))

        for p in sorted(root.rglob("*")):
            mode = p.lstat().st_mode
            data = (str(p.readlink()).encode() if p.is_symlink() else
                    p.read_bytes() if p.is_file() else b"")
            entry(p.relative_to(root).as_posix(), mode, data)
        entry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1)
        entry("dev/null", stat.S_IFCHR | 0o666, b"", 1, 3)
        entry("TRAILER!!!", 0, b"")
    return provenance


def parse_report(text):
    matches = re.findall(r"^VHE_USB_STORAGE ([^\r\n]+)", text, re.MULTILINE)
    if len(matches) != 1:
        return {}, len(matches)
    pairs = [field.split("=", 1) for field in matches[0].split()]
    if any(len(pair) != 2 or not pair[0] or not pair[1] for pair in pairs):
        return {}, len(matches)
    report = dict(pairs)
    if len(report) != len(pairs):
        return {}, len(matches)
    return report, len(matches)


def verdict(report, expected):
    if not isinstance(report, dict) or not all(isinstance(v, str) for v in report.values()):
        return False
    if re.fullmatch(r"[1-9][0-9]{0,2}", report.get("hubs", "")) is None:
        return False
    if expected is None:
        return (set(report) == {"result", "hubs", "observations", "seen_presence"}
                and report["result"] == "absent" and report["observations"] == "15"
                and report["seen_presence"] == "0")
    return (set(report) == {"result", "disk", "sectors", "ro", "sha256", "path", "hubs", "interfaces"}
            and report["result"] == "present" and report["sectors"] == "2048"
            and report["sha256"] == expected
            and re.fullmatch(r"sd[a-z]+", report["disk"]) is not None
            and re.fullmatch(r"/sys/devices/[^\s]+/usb[0-9]+/[0-9]+-[0-9]+(?:\.[0-9]+)*/[^\s]+",
                             report["path"]) is not None
            and report["ro"] == "1" and report["interfaces"] == "1")

def run_case(case, kernel, initrd, output):
    name, payload = case
    argv = ["qemu-system-x86_64", "-machine", "q35", "-accel", "tcg",
            "-m", "512", "-smp", "2", "-nodefaults", "-display", "none",
            "-serial", "stdio", "-monitor", "none", "-nic", "none",
            "-no-reboot", "-device", "qemu-xhci,id=xhci",
            "-kernel", str(kernel), "-initrd", str(initrd),
            "-append", "console=ttyS0 rdinit=/init quiet loglevel=3 panic=1"]
    expected = None
    with tempfile.TemporaryDirectory(prefix="vhe-media-") as directory:
        image = pathlib.Path(directory) / "media.raw"
        if payload is not None:
            image.write_bytes(payload)
            expected = digest(payload)
            argv += ["-drive", f"if=none,id=stick,format=raw,file={image},readonly=on",
                     "-device", "usb-storage,bus=xhci.0,port=1,drive=stick"]
        with (output / (name + ".serial.log")).open("wb") as log:
            try:
                process = subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT,
                                         timeout=90, check=False)
                code = process.returncode
            except subprocess.TimeoutExpired:
                code = None
        text = (output / (name + ".serial.log")).read_text(errors="replace")
        report, report_count = parse_report(text)
        unchanged = image.read_bytes() == payload if payload is not None else None
        ok = (code == 0 and report_count == 1 and verdict(report, expected)
              and unchanged is not False)
        result = {"case": name, "status": "PASS" if ok else "FAIL",
                  "exit_code": code, "report": report, "report_count": report_count,
                  "expected_sha256": expected, "media_unchanged": unchanged,
                  "argv": argv}
        (output / (name + ".json")).write_text(json.dumps(result, indent=2) + "\n")
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=pathlib.Path)
    parser.add_argument("--release", required=True)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    kernel = args.kernel.resolve()
    out = args.out.resolve()
    media_a = hashlib.sha256(b"VHE ordinary storage A").digest() * 32768
    media_b = hashlib.sha256(b"VHE ordinary storage B").digest() * 32768
    with tempfile.TemporaryDirectory(prefix="vhe-init-") as temp:
        root = pathlib.Path(temp) / "root"
        root.mkdir()
        initrd = pathlib.Path(temp) / "initramfs.cpio"
        modules = build_initramfs(root, args.release, initrd)
        (out / "inputs.json").write_text(json.dumps({
            "kernel_release": args.release, "kernel_sha256": digest(kernel.read_bytes()),
            "initramfs_sha256": digest(initrd.read_bytes()), "modules": modules,
            "qemu": subprocess.check_output(["qemu-system-x86_64", "--version"], text=True),
            "guest_init": GUEST_INIT}, indent=2) + "\n")
        # A negative/absence arm and two different benign media inputs.
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            cases = list(pool.map(lambda c: run_case(c, kernel, initrd, out),
                                  [("absent", None), ("media-a", media_a), ("media-b", media_b)]))
    swapped_rejected = not verdict(cases[1]["report"], digest(media_b))
    good = all(c["status"] == "PASS" for c in cases) and swapped_rejected
    summary = {"scope": "stock virtual USB storage, guest enumeration and read only",
               "cases": cases, "wrong_payload_control": swapped_rejected,
               "status": "PASS" if good else "FAIL"}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary))
    return 0 if good else 1


if __name__ == "__main__":
    raise SystemExit(main())
