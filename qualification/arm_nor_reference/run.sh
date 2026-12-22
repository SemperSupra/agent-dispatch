#!/usr/bin/env bash
# Generic upstream guest only; no physical storage, networking, or device firmware.
set -euo pipefail
out="$1"
mkdir -p "$out"; out="$(realpath "$out")"
kernel="$out/linux"
git init -q "$kernel"
git -C "$kernel" fetch --quiet --depth 1 https://github.com/torvalds/linux.git refs/tags/v6.12
git -C "$kernel" checkout --quiet --detach FETCH_HEAD
test "$(git -C "$kernel" rev-parse HEAD)" = adc218676eef25575469234709c2d87185ca223a
git -C "$kernel" rev-parse HEAD | tee "$out/kernel-ref.log"
make -C "$kernel" ARCH=arm CROSS_COMPILE=arm-linux-gnueabihf- multi_v7_defconfig
"$kernel/scripts/config" --file "$kernel/.config" -e BLK_DEV_INITRD -e DEVTMPFS -e MTD -e MTD_CFI -e MTD_CFI_INTELEXT -e MTD_PHYSMAP -e MTD_PHYSMAP_OF
make -C "$kernel" ARCH=arm CROSS_COMPILE=arm-linux-gnueabihf- olddefconfig
for key in BLK_DEV_INITRD DEVTMPFS MTD MTD_CFI MTD_CFI_INTELEXT MTD_PHYSMAP MTD_PHYSMAP_OF; do
  grep -Fx "CONFIG_$key=y" "$kernel/.config"
done | tee "$out/config-witness.log"
make -C "$kernel" ARCH=arm CROSS_COMPILE=arm-linux-gnueabihf- -j"$(nproc)" zImage >"$out/build.log" 2>&1
root="$out/initramfs"
mkdir -p "$root"/{proc,sys,dev}
arm-linux-gnueabihf-gcc -static -O2 -Wall -Wextra qualification/arm_nor_reference/init.c -o "$root/init"
(cd "$root"; find . -print0 | cpio --null -o --format=newc --quiet | gzip -n >"$out/initramfs.cpio.gz")
python3 - "$out/backing.raw" <<'PY'
from pathlib import Path
import sys
marker = b"GENERIC-QEMU-NOR-READONLY-V1"
Path(sys.argv[1]).write_bytes(marker + b"\xff" * (64 * 1024 * 1024 - len(marker)))
PY
chmod a-w "$out/backing.raw"
sha256sum "$out/backing.raw" | tee "$out/backing-before.log"
qemu-system-arm --version | tee "$out/qemu-version.log"
# The guest has no NIC. The only backing data is a temporary synthetic file.
timeout 120 qemu-system-arm -M virt,gic-version=2 -cpu cortex-a15 -accel tcg -m 256 -display none -monitor none -serial stdio -no-reboot -nic none -kernel "$kernel/arch/arm/boot/zImage" -initrd "$out/initramfs.cpio.gz" -append "console=ttyAMA0 rdinit=/init panic=1" -drive "if=pflash,unit=1,format=raw,readonly=on,file=$out/backing.raw" 2>&1 | tee "$out/serial.log"
sha256sum "$out/backing.raw" | tee "$out/backing-after.log"
python3 - "$out" <<'PY'
import pathlib, re, sys, hashlib
p=pathlib.Path(sys.argv[1])
rows=(p/'serial.log').read_text(errors='replace').splitlines()
def count(pattern):
    return sum(bool(re.fullmatch(pattern, x)) for x in rows)
marker=b"GENERIC-QEMU-NOR-READONLY-V1"
expected=hashlib.sha256(marker + b"\xff"*(64*1024*1024-len(marker))).hexdigest()
before=(p/'backing-before.log').read_text().split()[0]
after=(p/'backing-after.log').read_text().split()[0]
assert before == after == expected, "synthetic backing integrity HOLD"
assert count(r"NOR_GUEST_READY")==1 and count(r"NOR_DISCOVERY_PASS")==1
assert count(r"NOR_READONLY_WITNESS mtd[0-9]+ 67108864")==1
assert count(r"NOR_DISCOVERY_COUNTS [1-9][0-9]* 1")==1
assert not any(x.startswith("NOR_DISCOVERY_HOLD") for x in rows)
print("INDEPENDENT_REFERENCE_NOR_DISCOVERY_PASS",expected)
PY
