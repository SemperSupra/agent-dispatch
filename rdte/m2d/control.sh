set -euo pipefail
mkdir evidence
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends qemu-system-arm lz4 cpio
pkg="system-images;android-$1;default;arm64-v8a"
echo "$pkg" > evidence/package
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" "$pkg" </dev/null
p="$ANDROID_HOME/${pkg//;//}"
sha256sum "$p"/{ramdisk.img,system.img,vendor.img,kernel-ranchu,source.properties} >evidence/pins
file "$p"/{ramdisk.img,system.img,vendor.img,kernel-ranchu} >evidence/layout
case $(file -b "$p/ramdisk.img") in
 LZ4*) lz4 -dc "$p/ramdisk.img" >raw ;;
 gzip*) gzip -dc "$p/ramdisk.img" >raw ;;
 *) cp "$p/ramdisk.img" raw ;;
esac
cpio -it --quiet <raw >evidence/names
cpio -i --quiet --to-stdout init <raw >init.elf
file init.elf >evidence/init
sha256sum init.elf >>evidence/init
qemu-system-aarch64 --version >evidence/version
for mode in stock missing; do
 init=/init
 if [ "$mode" = missing ]; then init=/no-init; fi
 rc=0
 timeout 60 qemu-system-aarch64 -machine virt,gic-version=3 -cpu max -accel tcg -smp 2 -m 2048 -nodefaults -display none -nic none -serial stdio -no-reboot -kernel "$p/kernel-ranchu" -initrd "$p/ramdisk.img" -append "console=ttyAMA0 earlycon=pl011,0x9000000 panic=1 ignore_loglevel rdinit=$init androidboot.hardware=ranchu enforcing=1" >evidence/$mode.log 2>&1 || rc=$?
 echo "$mode $rc" >>evidence/status
done
grep -Ei 'first stage|first_stage|init: init' evidence/stock.log
grep -Ei 'no-init|No working init' evidence/missing.log
