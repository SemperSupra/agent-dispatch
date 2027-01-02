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
# BusyBox ip route filtering differs from iproute2. Keep the prior output for diagnosis.
echo "LEGACY_ROUTE_QUERY role=$role $(ip route show default)"
cat /proc/net/route
# Authoritative IPv4 kernel routing table: distinguish connected routes from /0.
has_default() {
  awk 'NR > 1 && $2 == "00000000" && $8 == "00000000" {found=1} END {exit !found}' /proc/net/route
}
[ -r /proc/net/route ] || fail route-table
if has_default; then fail default-route; fi
# Deliberate negative control inside the isolated guest, no external interface.
ip route add default via "$peer" dev eth0 || fail route-control-add
has_default || fail route-control-detection
ip route del default via "$peer" dev eth0 || fail route-control-delete
if has_default; then fail route-control-residual; fi
echo "GUEST_ROUTE_GUARD_PASS role=$role"
echo "GUEST_READY role=$role ip=$own mac=$mac default_route=none"
case "$(cat /proc/cmdline)" in
  *labmode=phased*)
    for expected in baseline partition recovery; do
      IFS= read -r stage < /dev/ttyS0 || fail stage-read
      [ "$stage" = "$expected" ] || fail stage-order
      case "$stage" in
        baseline) size=31;;
        partition) size=47;;
        recovery) size=63;;
      esac
      if ping -c 1 -W 3 -s "$size" "$peer" >/dev/null 2>&1; then
        result=REACHABLE
      else
        result=UNREACHABLE
      fi
      echo "GUEST_STAGE role=$role stage=$stage result=$result"
    done
    IFS= read -r stage < /dev/ttyS0 || fail retire-read
    [ "$stage" = retire ] || fail retire-order
    echo "GUEST_SHUTDOWN role=$role"
    poweroff -f
    exit 0;;
esac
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
