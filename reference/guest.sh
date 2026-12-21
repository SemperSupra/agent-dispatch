set -euo pipefail
mkdir -p root/{dev,sys,proc,mods}
docker run --rm -v "$PWD:/work" -w /work debian:bookworm-slim bash -ec '
 dpkg --add-architecture arm64
 apt-get -qq update
 apt-get -yqq install --no-install-recommends kmod xz-utils zstd >/tmp/install
 kernel=$(apt-cache depends linux-image-arm64:arm64 | awk "/Depends: linux-image-/{print \$2;exit}")
 echo "$kernel"
 apt-get download "$kernel"
 sha256sum *.deb
 dpkg-deb -x "$(ls *.deb|head -1)" sysroot
 v=$(ls sysroot/lib/modules|head -1)
 depmod -b "$PWD/sysroot" "$v" 2>/dev/null
 cp sysroot/boot/vmlinuz-* kernel
 for driver in virtio_pci virtio_gpu; do modprobe -d "$PWD/sysroot" -S "$v" --show-depends "$driver"; done | awk "/^insmod /{print \$2}" | awk "!seen[\$0]++" >list
 while read -r f; do
  n=$(basename "$f" |cut -d. -f1)
  case "$f" in *.xz) xzcat "$f";; *.zst) zstdcat "$f";; *) cat "$f";; esac >"root/mods/$n.ko"
  echo "/mods/$n.ko" >>root/modules
 done <list
 cat root/modules
 chmod -R a+rX root kernel'
aarch64-linux-gnu-gcc -static -I/usr/include/libdrm reference/guest.c -o root/init
(cd root; find . | cpio -o -H newc | gzip -1) >root.gz
sha256sum kernel root.gz
for test in plain android;do
 gpu=virtio-gpu-pci
 if [ "$test" = android ]; then gpu=virtio-gpu-rutabaga-pci,x-gfxstream-gles=on,x-gfxstream-composer=on,hostmem=256M;fi
 timeout 110 qb/qemu-system-aarch64 -machine virt -cpu max -smp 2 -m 2048 -nodefaults -nic none -display none -no-reboot -kernel kernel -initrd root.gz -append "console=ttyAMA0 rdinit=/init panic=1" -serial file:out/$test.serial -device "$gpu" >out/$test.host 2>&1 || tail -6 out/$test.host
 grep -E "DRM fd|GUEST_CAP|CAP_COUNT|cap sets|\[drm\]|panic" out/$test.serial | tail -16 || true
done
grep 'DRM fd [0-9]' out/plain.serial
grep 'CAP_COUNT 0' out/plain.serial
grep 'CAP_COUNT 2' out/android.serial