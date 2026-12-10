# Stock virtual USB storage: guest compatibility

This public-only experiment boots a disposable Linux guest with a minimal
BusyBox initramfs and stock QEMU XHCI. It tests a controller with no disk and
two different synthetic 1 MiB raw media images attached at USB port 1 in
separate guests. The guest observes a USB device path and hashes the entire
block device; the host checks the digest and confirms unchanged backing bytes.

## Requirements

Linux x86-64, Python 3, QEMU system emulator, BusyBox static, kmod, the selected
Linux kernel and its matching modules, and zstd/xz/gzip for compressed modules.
Use public distribution packages. No physical peripheral, real media, guest
networking, USB/IP, custom kernel, or proprietary image is needed.

```sh
python3 experiments/usb-storage-guest/run.py --kernel /path/to/readable/vmlinuz --release KERNEL_RELEASE --out storage-evidence
```

The runner records the kernel, module, initramfs and source digests, package
versions, serial logs and results. Three independent guest processes execute
with at most two concurrent processes, 90 seconds per case. The absent case
observes 15 one-second samples after loading the USB/storage drivers and
confirming a root hub. Every sample counts whole SCSI disk entries and USB
mass-storage interfaces separately. A device observed without a ready block
node is incomplete, not absent; observed presence is latched across the sample
window. The two present cases must each report exactly one
USB-backed disk of 2048 sectors, one storage interface, and a read-only flag,
matching the independently expected media
digest. The different media must not be accepted against each other's digest.
The host report parser rejects duplicate, malformed and unknown fields. Run the
offline fixture controls with `python3 experiments/usb-storage-guest/test_fixture.py`
and repeat with `python3 -O` before a native experiment. Old absence reports
without `seen_presence` retain their original scope, not this revised contract.
The backing files are read-only and compared before/after; guest write denial
is not tested.

This is a stock guest enumeration/read test, not a hotplug, reset, same-port
continuity, physical USB, transport, product-release, or security qualification.
The package versions are recorded, not claimed bitwise-reproducible across
future package updates.

Reference: https://www.qemu.org/docs/master/system/devices/usb.html

## Driver-readiness comparison

The readiness experiment compares two disposable guests using the same stock
virtual USB storage device and original synthetic media. In the first guest,
the loadable storage driver is not loaded during the 15-sample observation
window. In the second, it is loaded after two observed pending samples.
The first must report incomplete rather than absent; the second must
subsequently report a ready USB block device and the expected media digest.
Both cases must terminate normally with unchanged backing bytes.

```sh
python3 experiments/usb-storage-guest/test_readiness.py
python3 -O experiments/usb-storage-guest/test_readiness.py
python3 experiments/usb-storage-guest/readiness.py --kernel /path/to/readable/vmlinuz --release KERNEL_RELEASE --out readiness-evidence
```

This comparison requires a loadable usb-storage module. It retains actual
per-sample counts, module provenance and the final guest report. It does not
test hotplug, a physical device, write denial, USB/IP or product integration.

## Guest-visible lifecycle comparison

One disposable, networkless Linux guest begins with no USB storage attached.
Two different original read-only synthetic 1 MiB media images are attached and
removed sequentially at virtual XHCI port 1. The guest must report the sequence
absent, readable A, absent, readable B, absent, with two empty samples per
absence and the appropriate complete media digest per presence. The fixed
local monitor checks the emulator's model removal events, using distinct
fixture IDs. The guest must exit normally and both backing images must remain
unchanged.

```sh
python3 experiments/usb-storage-guest/test_lifecycle.py
python3 -O experiments/usb-storage-guest/test_lifecycle.py
python3 experiments/usb-storage-guest/lifecycle.py --kernel /path/to/readable/vmlinuz --release KERNEL_RELEASE --out lifecycle-evidence
```

The experiment is restricted to its own disposable emulator and synthetic
media. It does not expose a general control interface, use physical USB,
test network transport, establish device identity across real systems, test
write denial, or qualify product behavior or hardware. Guest observations
and emulator removal events are distinct scopes, not hardware attestations.

## Observation consistency regressions

The readiness validator checks that the load marker follows the second qualifying pending observation, with no later observation preceding the marker, and that readiness is the terminal sample. The lifecycle validator refuses already observed terminal errors or premature exit before advancing; a final successful exit can be reconciled with one final serial read. These checks cover observations made by this fixed fixture, not atomic process liveness, real device identity or product integration. The existing offline tests include ordinary positive controls, partial serial reads, LF/CRLF and terminal consistency cases. Both changed validators require their respective native fixture run before claiming successor qualification.
