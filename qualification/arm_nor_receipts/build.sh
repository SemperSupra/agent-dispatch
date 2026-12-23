#!/usr/bin/env bash
# Generic upstream guest only; no physical storage, networking, or device firmware.
set -euo pipefail
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1733101200
export KBUILD_BUILD_TIMESTAMP="$(date -u -d "@$SOURCE_DATE_EPOCH" "+%Y-%m-%d %H:%M:%S UTC")"
export KBUILD_BUILD_USER=reference KBUILD_BUILD_HOST=reference KBUILD_BUILD_VERSION=1
umask 022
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
(cd "$root"; find . -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +; find . -print0 | sort -z | cpio --null -o --format=newc --reproducible --quiet | gzip -n >"$out/initramfs.cpio.gz")
python3 - "$out" <<'PY'
from pathlib import Path
import sys
root = Path(sys.argv[1])
for case, marker in (("positive", b"GENERIC-QEMU-NOR-READONLY-V1"),
                     ("negative", b"GENERIC-QEMU-NOR-READONLY-X1")):
    p = root / (case + ".raw")
    p.write_bytes(marker + b"\xff" * (64 * 1024 * 1024 - len(marker)))
    p.chmod(0o444)
PY
qemu-system-arm --version | tee "$out/qemu-version.log"
# Independent guests; no NIC, no physical backing, no flash mutation.
run_case() {
  local case="$1" rc=0
  sha256sum "$out/$case.raw" >"$out/$case-before.log"
  timeout 120 qemu-system-arm -M virt,gic-version=2 -cpu cortex-a15 -accel tcg -m 256 -display none -monitor none -serial stdio -no-reboot -nic none -kernel "$kernel/arch/arm/boot/zImage" -initrd "$out/initramfs.cpio.gz" -append "console=ttyAMA0 rdinit=/init panic=1" -drive "if=pflash,unit=1,format=raw,readonly=on,file=$out/$case.raw" >"$out/$case-serial.log" 2>&1 || rc=$?
  printf '%s\n' "$rc" >"$out/$case-qemu-exit.log"
  sha256sum "$out/$case.raw" >"$out/$case-after.log"
  grep -E '^NOR_' "$out/$case-serial.log" || true
}
run_case positive & first=$!
run_case negative & second=$!
wait "$first"
wait "$second"
python3 qualification/arm_nor_reference/check.py "$out"

