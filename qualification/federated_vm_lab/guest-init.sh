#!/bin/busybox sh
export PATH=/bin
mount -t proc proc /proc || exec /bin/busybox poweroff -f
mount -t sysfs sysfs /sys || exec /bin/busybox poweroff -f
mount -t devtmpfs devtmpfs /dev || true
fail() { echo "GUEST_FAIL role=$role reason=$1"; poweroff -f; exit 1; }
role=unknown
case "$(cat /proc/cmdline)" in
  *labrole=a*) role=a; own=192.0.2.1; peer=192.0.2.2; mac=02:00:00:00:00:01;;
  *labrole=b*) role=b; own=192.0.2.2; peer=192.0.2.1; mac=02:00:00:00:00:02;;
  *) fail role;;
esac
while read -r module; do
  [ -z "$module" ] || insmod "$module" || fail module
done < /modules.list
for i in $(seq 1 10); do [ -e /sys/class/net/eth0/address ] && break; sleep 1; done
[ "$(cat /sys/class/net/eth0/address)" = "$mac" ] || fail mac
ip link set lo up || fail loopback
ip addr add "$own/24" dev eth0 || fail address
ip link set eth0 up || fail link
[ -z "$(ip route show default)" ] || fail default-route
echo "GUEST_READY role=$role ip=$own mac=$mac default_route=none"
for i in $(seq 1 45); do
  if ping -c 1 -W 1 "$peer" >/dev/null 2>&1; then
    echo "GUEST_PING_PASS role=$role peer=$peer"
    sleep 5
    echo "GUEST_SHUTDOWN role=$role"
    poweroff -f
    exit 0
  fi
  sleep 1
done
fail ping-timeout
