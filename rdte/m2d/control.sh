set -euo pipefail
mkdir m2d-output
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends qemu-system-arm lz4 cpio
pkg="system-images;android-$1;default;arm64-v8a"
echo "$pkg" > m2d-output/package
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" "$pkg" </dev/null
p="$ANDROID_HOME/${pkg//;//}"
sha256sum "$p"/{ramdisk.img,system.img,vendor.img,kernel-ranchu,source.properties} >m2d-output/pins
file "$p"/{ramdisk.img,system.img,vendor.img,kernel-ranchu} >m2d-output/layout
case $(file -b "$p/ramdisk.img") in
 LZ4*) lz4 -dc "$p/ramdisk.img" >raw ;;
 gzip*) gzip -dc "$p/ramdisk.img" >raw ;;
 *) cp "$p/ramdisk.img" raw ;;
esac
cpio -it --quiet <raw >m2d-output/names
cpio -i --quiet --to-stdout init <raw >init.elf
file init.elf >m2d-output/init
sha256sum init.elf >>m2d-output/init
qemu-system-aarch64 --version >m2d-output/version
gzip -dc "$p/kernel-ranchu" >Image
sha256sum Image >>m2d-output/pins
for mode in stock missing; do
 init=/init
 if [ "$mode" = missing ]; then init=/no-init; fi
 rc=0
 timeout 60 qemu-system-aarch64 -machine virt,gic-version=3 -cpu cortex-a57 -accel tcg -smp 2 -m 2048 -nodefaults -display none -nic none -serial stdio -no-reboot -kernel Image -initrd "$p/ramdisk.img" -append "console=ttyAMA0 earlycon=pl011,mmio32,0x9000000 panic=1 ignore_loglevel rdinit=$init androidboot.hardware=ranchu enforcing=1" >m2d-output/$mode.log 2>&1 || rc=$?
 echo "$mode $rc" >>m2d-output/status
done
grep -Ei 'first stage|first_stage|init: init' m2d-output/stock.log
grep -Ei "Kernel panic|No working init" m2d-output/missing.log
! grep -F "init first stage started" m2d-output/missing.log
