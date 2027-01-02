set -euo pipefail
mkdir -p out
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends libpulse0 libnss3 libxcomposite1 libxcursor1 libxi6 libxtst6 libxkbcommon0 libxrandr2 libglu1-mesa libasound2t64 libxkbcommon-x11-0 libxcb-cursor0
export PATH="$ANDROID_HOME/emulator:$ANDROID_HOME/platform-tools:$ANDROID_HOME/cmdline-tools/latest/bin:$PATH"
echo "$GITHUB_SHA" >out/ref
ls -l /dev/kvm
if ! test -w /dev/kvm; then sudo setfacl -m "u:$(id -un):rw" /dev/kvm; fi
sdkmanager --list > available
grep -E 'system-images;android-(30|34);(default|google_apis);x86_64 ' available |tee out/available
pkg="system-images;android-$API;default;x86_64"
if ! grep -Fq "$pkg " available; then pkg="system-images;android-$API;google_apis;x86_64"; fi
echo "$pkg" >out/pkg
sdkmanager "emulator" "$pkg" </dev/null
export ANDROID_USER_HOME="$RUNNER_TEMP/android"
export ANDROID_AVD_HOME="$ANDROID_USER_HOME/avd"
mkdir -p "$ANDROID_AVD_HOME"
echo no | avdmanager create avd --force -n trial -k "$pkg"
if ! test -f "$ANDROID_AVD_HOME/trial.ini"; then find "$HOME" "$RUNNER_TEMP" -name trial.ini -exec cp {} "$ANDROID_AVD_HOME/trial.ini" \; ; fi
test -s "$ANDROID_AVD_HOME/trial.ini"
emulator -list-avds | grep -x trial
emulator -version >out/emulator-version
img="$ANDROID_HOME/${pkg//;//}"
sha256sum "$img"/{system.img,ramdisk.img,source.properties} >out/inputs
export ANDROID_SERIAL=emulator-5554
adb start-server
emulator @trial -port 5554 -accel on -cores 2 -memory 3072 -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect > emu.log 2>&1 &
emu=$!
trap 'tail -35 emu.log; timeout 10 adb emu kill >/dev/null 2>&1 || kill "$emu" || true' EXIT
bash build.sh >build.log 2>&1 || cat build.log
kill -0 "$emu"
boot(){
  timeout 180 adb wait-for-device || { tail -30 emu.log; return 1; }
  for i in {1..100}; do
    if [[ "$(adb shell getprop sys.boot_completed | tr -d '\r')" = 1 ]]; then break; fi
    sleep 2
  done
  local p=out/$1
  adb shell 'getprop sys.boot_completed; getprop init.svc.servicemanager; getprop ro.build.fingerprint; getprop ro.product.cpu.abi; cat /proc/sys/kernel/random/boot_id; getenforce' | tr -d '\r' | tee "$p.state"
  adb shell ps -A -o PID,PPID,NAME | tr -d '\r' | awk '$1==1||$3=="servicemanager"||$3=="system_server"' |tee "$p.ps"
  adb shell service list |tr -d '\r' > "$p.registry"
  adb shell service check package |tee "$p.present"
  adb shell service check m2.unregistered |tee "$p.absent"
  adb shell service call package 1598968902 |tee "$p.parcel"
  adb shell 'sha256sum /system/bin/init /system/bin/servicemanager' 2>&1 |tee "$p.bin" || echo "binary hashes unavailable under shell policy"
  adb shell 'ls -lZ /system/bin/init /system/bin/servicemanager /linkerconfig/ld.config.txt; getprop init.svc.zygote' >"$p.metadata" 2>&1 || true
  test "$(head -1 "$p.state")" = 1
}
boot first
adb reboot
sleep 5
boot second
test "$(sed -n 5p out/first.state)" != "$(sed -n 5p out/second.state)"
adb install -t tmp/trial.apk
adb shell am start -W -n org.example.m2test/.Client >out/start
for i in {1..45}; do
  adb logcat -d -v raw -s M2Trial:I >out/transactions
  if grep -Eq 'RECOVERED|FAIL' out/transactions; then break; fi
  sleep 1
done
cat out/transactions
grep -qx RECOVERED out/transactions
grep -q 'package: \[android.content.pm.IPackageManager\]' out/second.registry
