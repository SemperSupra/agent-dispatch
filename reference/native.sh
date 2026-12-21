set -eu
adb pull /system/lib64/libbinder_ndk.so ./libbinder_ndk.so
sha256sum libbinder_ndk.so
ndk=$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V |tail -1)
"$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android30-clang++" -std=c++17 -static-libstdc++ reference/native.cpp ./libbinder_ndk.so -o native
p=/data/local/tmp/refprobe
adb push native "$p"
adb shell chmod 755 "$p"
adb shell "$p"
adb shell "$p serve" >receipts/provider1 2>&1 & first=$!
sleep 2
cat receipts/provider1
if ! grep -q '^ADD 0 ' receipts/provider1;then wait "$first" || true; echo REGISTRATION_UNAVAILABLE; exit 2;fi
adb shell "$p client" >receipts/client 2>&1 & client=$!
wait "$first"
sleep 1
adb shell "$p serve" >receipts/provider2 2>&1 & second=$!
wait "$client"
wait "$second"
cat receipts/provider2 receipts/client
grep RECOVERY_OK receipts/client