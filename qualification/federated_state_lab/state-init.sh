#!/bin/busybox sh
export PATH=/bin
fail() { echo "STATE_FAIL reason=$1"; poweroff -f; exit 1; }
mount -t proc proc /proc || fail proc
mount -t sysfs sysfs /sys || fail sys
mount -t devtmpfs devtmpfs /dev || fail dev
role=unknown
phase=unknown
for arg in $(cat /proc/cmdline); do
  case "$arg" in
    labrole=a) role=a;; labrole=b) role=b;;
    labphase=seed) phase=seed;; labphase=resume) phase=resume;;
    labphase=verify) phase=verify;; labphase=reject) phase=reject;;
  esac
done
[ "$role" != unknown ] && [ "$phase" != unknown ] || fail args
while read -r module; do
  [ -z "$module" ] || insmod "$module" || fail module
done < /modules.list
for i in $(seq 1 10); do [ -b /dev/vda ] && break; sleep 1; done
[ -b /dev/vda ] || fail no-disk
[ "$(cat /sys/block/vda/serial)" = "state-$role" ] || fail serial
[ ! -e /dev/vdb ] || fail extra-disk
echo "STATE_BOOT role=$role phase=$phase id=$(cat /proc/sys/kernel/random/boot_id)"
/bin/state "$role" "$phase" || fail state-control
echo "STATE_RETIRED role=$role phase=$phase"
poweroff -f
