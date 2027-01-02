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
confirming a root hub. The two present cases must each report exactly one
USB-backed disk of 2048 sectors, matching the independently expected media
digest. The different media must not be accepted against each other's digest.
The backing files are read-only and compared before/after; guest write denial
is not tested.

This is a stock guest enumeration/read test, not a hotplug, reset, same-port
continuity, physical USB, transport, product-release, or security qualification.
The package versions are recorded, not claimed bitwise-reproducible across
future package updates.

Reference: https://www.qemu.org/docs/master/system/devices/usb.html
