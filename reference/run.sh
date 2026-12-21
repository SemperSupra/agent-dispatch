set -eu
mkdir receipts
api=$1
export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$ANDROID_HOME/cmdline-tools/latest/bin:$PATH"
echo "android api $api"; ls -l /dev/kvm; test -c /dev/kvm
sudo apt-get install -y acl python3-pil || { sudo apt-get update -qq; sudo apt-get install -y acl python3-pil; }
sudo setfacl -m u:"$(id -un)":rw /dev/kvm
img="system-images;android-$api;google_apis;x86_64"
sdkmanager "platforms;android-34" "build-tools;34.0.0" emulator "$img" > /tmp/install
export ANDROID_USER_HOME=$HOME/.android
export ANDROID_AVD_HOME=$ANDROID_USER_HOME/avd
mkdir -p "$ANDROID_AVD_HOME"
dir=$ANDROID_AVD_HOME/test.avd
echo no | avdmanager create avd -n test -k "$img" -p "$dir" -f
test -s "$dir/config.ini"
printf 'avd.ini.encoding=UTF-8\npath=%s\ntarget=android-%s\n' "$dir" "$api" > "$ANDROID_AVD_HOME/test.ini"
emulator -list-avds | grep -x test
emulator -verbose -avd test -no-window -no-audio -no-snapshot -no-boot-anim -gpu swiftshader_indirect -cores 2 -memory 3072 >/tmp/emulator.log 2>&1 &
emu=$!
trap 'tail -20 /tmp/emulator.log; adb emu kill || true' EXIT
for i in {1..70}; do kill -0 "$emu"; if timeout 2 adb wait-for-device; then break; fi; done
timeout 260 bash -c 'until adb shell getprop sys.boot_completed | grep -q 1; do sleep 3; done'
exec > >(tee receipts/report) 2>&1
adb shell getprop ro.build.fingerprint
adb shell getenforce | grep Enforcing
adb shell service check SurfaceFlinger | grep 'found$' | grep -v 'not found'
adb shell dumpsys SurfaceFlinger > /tmp/sf
grep -iE 'GLES|SwiftShader|ANGLE \(' /tmp/sf | head -15
adb shell getprop ro.hardware.egl
adb shell uname -r
adb shell ls /dev/dri /dev/goldfish_pipe /dev/goldfish_address_space || true
adb shell logcat -b all -d -s SurfaceFlinger:I EGL_emulation:I hwcomposer:I | head -120 >receipts/graphics
adb shell service check activity
adb shell dumpsys activity activities | grep -im1 activity
for name in system_server zygote64 surfaceflinger; do echo "$name $(adb shell pidof $name)";done
for prop in ro.boot.qemu.gltransport ro.boot.qemu.gltransport.name ro.hardware.egl ro.hardware.gralloc ro.hardware.vulkan; do echo "$prop=$(adb shell getprop "$prop")"; done
grep -iE 'gfxstream|Graphics backend|renderer version|OpenGL ES Translator|GL transport' /tmp/emulator.log | head -25 >receipts/host || true
ndk=$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V |tail -1)
"$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android30-clang" reference/egl.c -lEGL -lGLESv2 -o egltest
adb push egltest /data/local/tmp/egltest
adb shell chmod 755 /data/local/tmp/egltest
adb shell /data/local/tmp/egltest
monitor(){
 initial=$(adb shell pidof surfaceflinger)
 test -n "$initial"
 for i in {0..12}; do
  sf=$(adb shell pidof surfaceflinger)
  echo "$(date +%s) $sf $(adb shell service check SurfaceFlinger)"
  test "$initial" = "$sf"
  if [ "$i" != 12 ];then sleep 5;fi
 done
}
monitor > receipts/samples & monitor_pid=$!
b=$ANDROID_HOME/build-tools/34.0.0
j=$ANDROID_HOME/platforms/android-34/android.jar
mkdir classes
javac -source 8 -target 8 -classpath "$j" -d classes reference/Probe.java
"$b/d8" --min-api 30 --lib "$j" classes/test/ref/*.class
"$b/aapt" package -f -M reference/AndroidManifest.xml -I "$j" -F probe.apk
zip -q probe.apk classes.dex
keytool -genkeypair -keystore /tmp/test.jks -storepass android -keypass android -alias test -dname CN=Test -keyalg RSA -validity 1
"$b/apksigner" sign --ks /tmp/test.jks --ks-pass pass:android probe.apk
adb install probe.apk
adb logcat -c
adb shell input keyevent 82
adb shell am start -W -n test.ref/.Probe
sleep 14
adb exec-out screencap -p > receipts/frame0.png
adb shell input tap 160 320
sleep 3
adb logcat -d -s RefProbe:I AndroidRuntime:E > receipts/events
cat receipts/events
adb exec-out screencap -p > receipts/frame1.png
/usr/bin/python3 reference/check.py
grep -q 'RECOVERY_OK' receipts/events || echo APP_RECOVERY_MISSING
for name in system_server zygote64 surfaceflinger; do echo "$name $(adb shell pidof $name)";done

wait "$monitor_pid"
cat receipts/samples
test "$(grep -c 'SurfaceFlinger: found' receipts/samples)" -eq 13
adb shell /data/local/tmp/egltest
