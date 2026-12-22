#!/usr/bin/env bash
# Resolver configuration withdrawal on synthetic local fixtures.
set -Eeuo pipefail
out=$1
mkdir -p "$out"
cell() (
  set -Eeuo pipefail
  first=$1; policy=$2; second=$((3-first))
  ns="cache-$BASHPID"; work=$(mktemp -d)
  cleanup() {
    set +e
    for log in "$work"/{up1,up2,cache}.log; do
      if [[ -f "$log" ]]; then echo "LOG $(basename "$log")"; cat "$log"; fi
    done
    sudo ip netns pids "$ns" | xargs -r sudo kill -TERM || true
    sudo ip netns del "$ns" || true
    rm -rf "$work"
  }
  trap cleanup EXIT
  sudo ip netns add "$ns"
  sudo ip -n "$ns" link set lo up
  for i in 1 2 53; do sudo ip -n "$ns" -6 addr add "fd42:41::$i/128" dev lo nodad; done
  test -z "$(sudo ip -n "$ns" route show default)"
  test -z "$(sudo ip -n "$ns" -6 route show default)"
  for i in 1 2; do
    suffix=$((66+11*i))
    sudo ip netns exec "$ns" dnsmasq --no-daemon --conf-file=/dev/null --bind-interfaces --listen-address="fd42:41::$i" --no-hosts --no-resolv --log-queries --local-ttl=60 --host-record="service.test,fd42:41::$suffix" --host-record="fresh.test,fd42:41::$suffix" >"$work/up$i.log" 2>&1 &
  done
  printf 'nameserver fd42:41::%s\nnameserver fd42:41::%s\n' "$first" "$second" >"$work/servers"
  flags=()
  if [[ "$policy" == clear ]]; then flags+=(--clear-on-reload); fi
  sudo ip netns exec "$ns" dnsmasq --no-daemon --conf-file=/dev/null --bind-interfaces --listen-address=fd42:41::53 --strict-order --no-hosts --resolv-file="$work/servers" --log-queries --min-cache-ttl=60 "${flags[@]}" >"$work/cache.log" 2>&1 &
  sleep 2
  query() {
    sudo ip netns exec "$ns" python3 - "$1" "$2" <<'PY'
import os,socket,struct,ipaddress,sys
name,expected=sys.argv[1:]
q=b''.join(bytes([len(x)])+x.encode() for x in name.split('.'))+bytes.fromhex('00001c0001')
with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as s:
    s.settimeout(4)
    s.connect(('fd42:41::53',53))
    tx=os.urandom(2)
    s.send(tx+struct.pack('!5H',256,1,0,0,0)+q)
    data=s.recv(4096)
assert data[:2]==tx and data[2]&128 and data[3]&15==0
assert data[4:8]==bytes.fromhex('00010001') and data[12:12+len(q)]==q
rr=data[12+len(q):]
kind,cls,ttl,size=struct.unpack('!HHIH',rr[2:12])
assert rr[:2]==bytes.fromhex('c00c') and (kind,cls,size)==(28,1,16)
answer=str(ipaddress.IPv6Address(rr[12:28]))
assert answer==expected or (expected=='observe' and answer in ('fd42:41::77','fd42:41::88')), (answer,expected)
print('QUERY',name,answer,'TTL',ttl)
PY
  }
  initial="fd42:41::$((66+11*first))"
  alternate="fd42:41::$((66+11*second))"
  query service.test "$initial"
  query service.test "$initial"
  grep -F "forwarded service.test to fd42:41::$first" "$work/cache.log"
  grep -F "cached service.test is $initial" "$work/cache.log"
  echo "WARM_CACHE_PASS"
  # Remove only the preferred server from configuration. Both remain available.
  printf 'nameserver fd42:41::%s\n' "$second" >"$work/servers.next"
  mv "$work/servers.next" "$work/servers"
  sleep 3
  query fresh.test "$alternate"
  grep -F "forwarded fresh.test to fd42:41::$second" "$work/cache.log"
  echo "WITHDRAWAL_RELOAD_PASS"
  if [[ "$policy" == clear ]]; then
    query service.test "$alternate"
    grep -F "forwarded service.test to fd42:41::$second" "$work/cache.log"
    echo "CLEARED_CACHE_RECOVERY_PASS"
  else
    result=$(query service.test observe)
    echo "$result"
    if [[ "$result" == *"$initial"* ]]; then
      echo RETAINED_OLD_CACHE
    else
      echo RELOADED_FRESH_CACHE
    fi
  fi
)
pids=()
rc=0
for first in 1 2; do
  for policy in clear retain; do
    cell "$first" "$policy" >"$out/$first-$policy.log" 2>&1 &
    pids+=("$!")
  done
done
for pid in "${pids[@]}"; do wait "$pid" || rc=1; done
for first in 1 2; do for policy in clear retain; do
  echo "CELL $first-$policy"; cat "$out/$first-$policy.log"
done; done
exit "$rc"
