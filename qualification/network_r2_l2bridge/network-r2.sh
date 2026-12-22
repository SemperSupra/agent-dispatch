#!/usr/bin/env bash
# Public-safe kernel dataplane experiment: three isolated netns, one real bridge,
# upstream DHCP via dnsmasq, client DHCP via BusyBox, link-fault and recovery.
# No physical router, Wi-Fi, FRITZ!Mesh, firmware, private source or credentials.
set -Eeuo pipefail
umask 077

if [ "$#" -ne 1 ]; then
  echo "usage: network-r2.sh <output-json>" >&2
  exit 2
fi
OUTPUT="$1"
if [[ -z "${CELL:-}" ]]; then
  OUTPUT=$(realpath "$OUTPUT")
  mkdir -p "$OUTPUT.pkg"
  (cd "$OUTPUT.pkg" && apt-get download dhcpcd-base && dpkg-deb -x *.deb .)
  rc=0
  for mode in ra-only ra-stateless managed control2 control3 stock1 stock2 stock3; do
    CELL="$mode" bash "$0" "$OUTPUT" > "$OUTPUT.$mode" 2>&1 &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do wait "$pid" || rc=1; done
  for mode in ra-only ra-stateless managed control2 control3 stock1 stock2 stock3; do echo "CELL $mode"; cat "$OUTPUT.$mode"; done
  if [ "$rc" = 0 ]; then
    python3 - "$OUTPUT" <<'PY'
import json,sys,pathlib
path=pathlib.Path(sys.argv[1])
def ordered(mode,markers):
    lines=pathlib.Path(str(path)+'.'+mode).read_text().splitlines()
    pos=-1
    for marker in markers:
        if lines.count(marker)!=1 or lines.index(marker)<=pos:
            raise SystemExit('missing, repeated or late: '+marker)
        pos=lines.index(marker)
ordered('ra-only',['RA_FLAGS ra-only 0','SLAAC_DNS_PASS ra-only'])
ordered('ra-stateless',['RA_FLAGS ra-stateless 64','INFORMATION_REPLY_NO_IA_PASS','SLAAC_DNS_PASS ra-stateless','OPTION23_PASS fd42:41::1 fd42:41::77','RDNSS_DIFFERENTIAL_PASS fd42:41::2 fd42:41::88'])
ordered('managed',[k+' '+phase for phase in ('initial','recovery') for k in ('RA_DEFAULT_PASS','SOURCE_SELECTED','DHCPV6_REPLY_AND_DNS_OPTION_PASS','LEASE_BOUND_AAAA_PASS')]+['RETAINED_STATE_PATH_LOSS_PASS','NO_CLIENT_RESET_AAAA_RECOVERY_PASS','RENEW_TIMEOUT','REBIND_TIMEOUT','EXPIRY_CORRELATION_PASS','EXPIRED_SOURCE_REJECTED','RA_DEFAULT_PASS expired','SOURCE_SELECTED expired','DHCPV6_REPLY_AND_DNS_OPTION_PASS expired','LEASE_BOUND_AAAA_PASS expired'])
for i in ('1','2','3'): ordered('stock'+i,['EXPIRY_CORRELATION_PASS','CLIENT_CONTINUITY_PASS','AUTO_AAAA_PASS'])
for i in ('2','3'): ordered('control'+i,['EXPIRY_CORRELATION_PASS','LEASE_BOUND_AAAA_PASS expired'])
ordered('ra-stateless',['CACHE_PASS 1','CACHE_PASS 2','GLIBC_PASS 1','GLIBC_PASS 2'])
v=json.loads(path.read_text())
v.update(distinct_resolver_answers=True,expiry_reacquisition=True,ra_only_rdnss=True,stateless_information_reply=True,retained_state_dns_recovery=True)
path.write_text(json.dumps(v,indent=2,sort_keys=True)+'\n')
print('ORDERED_POLICY_AND_PATH_WITNESSES_PASS')
PY
  fi
  exit "$rc"
fi
range="fd42:41::,auto"
case "$CELL" in
  managed|control*|stock*) range="fd42:41::100,fd42:41::120,64,2m";;
  ra-only|ra-stateless) range="fd42:41::,$CELL,64,5m";;
  *) exit 2;;
esac
NS_UP="r2-up-$$"
NS_BR="r2-ap-$$"
NS_STA="r2-sta-$$"
TMP="$(mktemp -d)"
DAEMON_PID=""
aux=()
cleanup() {
  set +e
  if [ -n "$DAEMON_PID" ]; then
    sudo kill "$DAEMON_PID" >/dev/null 2>&1 || true
  fi
  for ns in "$NS_UP" "$NS_BR" "$NS_STA" "${aux[@]}"; do
    sudo ip netns pids "$ns" 2>/dev/null | xargs -r sudo kill -TERM >/dev/null 2>&1 || true
    sudo ip netns del "$ns" >/dev/null 2>&1 || true
  done
  rm -rf "$TMP"
}
trap cleanup EXIT

# No host-network interface is changed; links are wholly inside fresh namespaces.
sudo ip netns add "$NS_UP"
sudo ip netns add "$NS_BR"
sudo ip netns add "$NS_STA"
for ns in "$NS_UP" "$NS_BR" "$NS_STA"; do
  sudo ip -n "$ns" link set lo up
done

sudo ip -n "$NS_UP" link add rtr0 type veth peer name up0 netns "$NS_BR"
sudo ip -n "$NS_STA" link add sta0 type veth peer name down0 netns "$NS_BR"

sudo ip -n "$NS_UP" address add 198.18.41.1/24 dev rtr0
sudo ip -n "$NS_UP" link set rtr0 up
sudo ip -n "$NS_BR" link add br0 type bridge
sudo ip -n "$NS_BR" link set up0 master br0
sudo ip -n "$NS_BR" link set down0 master br0
sudo ip -n "$NS_BR" link set up0 up
sudo ip -n "$NS_BR" link set down0 up
sudo ip -n "$NS_BR" link set br0 up
sudo ip -n "$NS_STA" link set sta0 up
sudo ip netns exec "$NS_BR" sysctl -q -w net.ipv4.ip_forward=0

# Verify AP has no global IPv4 address and no forwarding, only a single L2 bridge.
if sudo ip -n "$NS_BR" -4 -o addr show dev br0 | grep -q 'inet '; then
  echo "ERROR: bridge obtained a router address" >&2
  exit 1
fi
if [ "$(sudo ip netns exec "$NS_BR" sysctl -n net.ipv4.ip_forward)" != "0" ]; then
  echo "ERROR: AP is unexpectedly forwarding IPv4" >&2
  exit 1
fi
sudo ip -n "$NS_BR" -o link show up0 | grep -q 'master br0'
sudo ip -n "$NS_BR" -o link show down0 | grep -q 'master br0'

sudo ip -n "$NS_UP" -6 addr add fd42:41::1/64 dev rtr0 nodad
sudo ip netns exec "$NS_UP" sysctl -qw net.ipv6.conf.all.forwarding=1
sudo ip netns exec "$NS_STA" sysctl -qw net.ipv6.conf.sta0.accept_ra=2
sleep 2
# Synthetic router is the single DHCP server. 198.18.0.0/15 is reserved for tests.
sudo ip netns exec "$NS_UP" dnsmasq --no-daemon --log-dhcp \
  --interface=rtr0 --bind-interfaces --except-interface=lo --no-hosts --no-resolv --conf-file=/dev/null --host-record=service.test,198.18.41.77,fd42:41::77 --enable-ra --dhcp-range="$range" --dhcp-option=option6:dns-server,[fd42:41::1] \
  --dhcp-authoritative --dhcp-range=198.18.41.100,198.18.41.120,255.255.255.0,2m \
  --dhcp-option=3,198.18.41.1 --dhcp-option=6,198.18.41.1 \
  --dhcp-leasefile="$TMP/leases" --pid-file="$TMP/dnsmasq.pid" \
  --log-facility="$TMP/dnsmasq.log" > "$TMP/dnsmasq.stdout" 2>&1 &
DAEMON_PID="$!"
sleep 1
if ! kill -0 "$DAEMON_PID" >/dev/null 2>&1; then
  cat "$TMP/dnsmasq.stdout" >&2 || true
  echo "ERROR: isolated DHCP server failed" >&2
  exit 1
fi

if [[ "$CELL" == stock* ]]; then
  client=$(find "$OUTPUT.pkg" -type f -name dhcpcd | head -1)
  test -n "$client"
  cd "$TMP"
  trap 'sudo cat client.log 2>/dev/null || true; cleanup' EXIT
  printf 'interface sta0\nia_na 1\n' > conf
  sudo ip netns exec "$NS_STA" unshare -m --propagation private bash -ec '
    mount -t tmpfs tmpfs /run
    mount -t tmpfs tmpfs /var/lib
    mkdir -p /var/lib/dhcpcd /var/lib/dhcpcd5 /run/dhcpcd /var/lib/private/dhcpcd
    "$1" --version
    echo "$BASHPID" > process
    exec "$1" -6 -B -d -f "$PWD/conf" -c /bin/true sta0
  ' _ "$client" >client.log 2>&1 &
  worker=$!
  live() {
    if ! kill -0 "$worker" 2>/dev/null; then
      status=0
      wait "$worker" || status=$?
      echo "CLIENT_EXIT $status"
      exit 1
    fi
    if [[ -s process ]]; then sudo kill -0 "$(sudo cat process)"; fi
  }
  observe() {
    for ((attempt=0;attempt<$1;attempt++)); do
      live
      row=$(sudo ip -n "$NS_STA" -6 -o addr show dev sta0 scope global | grep -v tentative || true)
      if [[ "$row" == *fd42:41::* && "$row" == *valid_lft* ]]; then
        echo "ADDRESS_SAMPLE $(cut -d' ' -f1 /proc/uptime) $row"
        echo "$(cut -d' ' -f1 /proc/uptime) $(awk '{print $4}' <<<"$row" | cut -d/ -f1) $(cut -d' ' -f1 /proc/uptime)" >> grants
        return
      fi
      sleep .25
    done
    echo HOLD_NO_ADDRESS
    exit 1
  }
  observe 160
  sudo grep -Ei '120s|120 seconds|120 sec|120$|120,' client.log || true
  identity=$(sudo cat process)
  sudo grep -qx dhcpcd "/proc/$identity/comm"
  echo "CLIENT_PID $identity"
  sudo ip netns exec "$NS_STA" ping -6 -c1 -W2 fd42:41::1
  sudo ip -n "$NS_BR" link set down0 nomaster
  sudo ip netns exec "$NS_STA" python3 -u - <<'PY'
import os,json,time,socket,struct,subprocess,sys,errno
def need(test,reason):
    if not test: raise SystemExit(reason)
start,ip,ack=open('grants').readline().split()
start=float(start)
valid=120
idx=socket.if_nametoindex('sta0')
print('FIRST_SAMPLE_WINDOW',start,ack,ip)
def elapsed(): return time.monotonic()-start
def present():
    row=json.loads(subprocess.check_output(['ip','-j','-6','addr','show','dev','sta0']))[0]
    need(row['ifindex']==idx and {'UP','LOWER_UP'}<=set(row['flags']),'carrier changed')
    return any(a['local']==ip for a in row['addr_info'])
# Measure userspace receipt, not the kernel's internal deletion timestamp.
import select
def deleted(buf, index, target):
    while buf:
        size,kind=struct.unpack_from('=IH',buf)
        need(16<=size<=len(buf),'netlink length')
        msg,buf=buf[:size],buf[(size+3)&~3:]
        if kind!=21: continue  # RTM_DELADDR
        family,_,_,_,dev=struct.unpack_from('=BBBBI',msg,16)
        if family!=socket.AF_INET6 or dev!=index: continue
        attrs=msg[24:]
        while attrs:
            n,key=struct.unpack_from('=HH',attrs)
            need(4<=n<=len(attrs),'attribute length')
            if key in (1,2) and attrs[4:n]==target: return True
            attrs=attrs[(n+3)&~3:]
    return False

def usable():
    with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as probe:
        try: probe.bind((ip,0))
        except OSError as e:
            need(e.errno==errno.EADDRNOTAVAIL,'unexpected bind failure')
            return False
    return True

target=socket.inet_pton(socket.AF_INET6,ip)
with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,socket.NETLINK_ROUTE) as events:
    events.bind((0,0x100))  # RTMGRP_IPV6_IFADDR
    need(present() and usable(),'missing pre-expiry control')
    removed=denied=observed=None
    last_ok=elapsed()
    next_poll=last_ok
    while None in (removed,denied,observed):
        need(elapsed()<valid+12,'incomplete expiry trace')
        if select.select([events],[],[],.025)[0]:
            data,peer=events.recvfrom(65536)
            received=elapsed()
            if peer[0]==0 and deleted(data,idx,target):
                removed=received
                print('DELADDR_RECEIVED',round(removed,4))
        sample=elapsed()
        if usable():
            need(denied is None,'unexpected address return')
            last_ok=sample
        elif denied is None:
            denied=elapsed()
            print('BIND_WINDOW',round(last_ok,4),round(denied,4))
        if observed is None and elapsed()>=next_poll:
            if not present(): observed=elapsed()
            next_poll=elapsed()+.25
print('REMOVAL_SECONDS',round(observed,4))
print('EXPIRY_DELTAS',json.dumps(dict(valid=valid,last_bind=last_ok,first_denial=denied,
      event_receipt=removed,poll_absent=observed,poll_minus_event=observed-removed)))
need(min(removed,denied,observed)>=valid-5,'early loss')
need(denied-last_ok<.5,'insufficient sampling resolution')
print('EXPIRY_CORRELATION_PASS')
with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as probe:
    try: probe.bind((ip,0))
    except OSError as e: need(e.errno==errno.EADDRNOTAVAIL,'wrong bind error')
    else: raise SystemExit('expired address usable')

PY
  sudo ip -n "$NS_BR" link set down0 master br0
  observe 600
  live
  test "$(sudo cat process)" = "$identity"
  echo CLIENT_CONTINUITY_PASS
  sudo ip netns exec "$NS_STA" python3 - <<'PY'
import socket,struct,subprocess,ipaddress,os
def need(test,reason):
    if not test: raise SystemExit(reason)
ip=subprocess.check_output(['ip','-6','-o','addr','show','dev','sta0','scope','global']).decode().split()[3].split('/')[0]
resolver='fd42:41::1'
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as dns:
    dns.settimeout(4)
    dns.bind((str(ip),0))
    dns.connect((resolver,53))
    q = bytes.fromhex('0773657276696365047465737400001c0001')
    tx = os.urandom(2)
    dns.send(tx + struct.pack('!5H',256,1,0,0,0) + q)
    data = dns.recv(4096)
    need(data[:2]==tx and data[2]&128 and data[3]&15==0 and data[4:8]==bytes.fromhex('00010001') and data[12:12+len(q)]==q,'AAAA header')
    rr = data[12+len(q):]
    need(rr[:6]==bytes.fromhex('c00c001c0001') and rr[10:12]==bytes.fromhex('0010') and rr[12:28]==ipaddress.IPv6Address('fd42:41::77').packed,'AAAA record')

need(ip==open('grants').readlines()[-1].split()[1],'wrong binding')
print('AUTO_AAAA_PASS')
PY
  exit 0
fi

if [[ "$CELL" == ra-* ]]; then
  sudo ip netns exec "$NS_STA" python3 -u - "$CELL" <<'PY'
import ipaddress,json,os,socket,struct,subprocess,sys,time
def need(test,reason):
    if not test: raise SystemExit(reason)
mode=sys.argv[1]
idx=socket.if_nametoindex('sta0')
def read(*args):
    return json.loads(subprocess.check_output(['ip','-j','-6',*args]))
def opt(k,v): return struct.pack('!HH',k,len(v))+v
with socket.socket(socket.AF_INET6,socket.SOCK_RAW,socket.IPPROTO_ICMPV6) as rs:
    rs.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_HOPS,255)
    rs.settimeout(10)
    rs.sendto(bytes([133])+bytes(7),('ff02::2',0,0,idx))
    deadline=time.monotonic()+12
    while True:
        need(time.monotonic()<deadline,'RA timeout')
        ra,src=rs.recvfrom(4096)
        if ra[0]==134: break
    flags=ra[5]&192
    print('RA_FLAGS',mode,flags)
    need(flags==(64 if mode=='ra-stateless' else 0),'M/O flags')
    buf=ra[16:]
    servers=[]
    while buf:
        n=buf[1]*8
        need(0<n<=len(buf),'option length')
        if buf[0]==25 and int.from_bytes(buf[4:8],'big')>0:
            servers.extend(str(ipaddress.IPv6Address(buf[i:i+16])) for i in range(8,n,16))
        buf=buf[n:]
    print('RDNSS_COUNT',len(servers))
for _ in range(30):
    ips=[a['local'] for a in read('addr','show','dev','sta0')[0]['addr_info'] if a['scope']=='global' and not a.get('tentative')]
    if ips: break
    time.sleep(.2)
need(ips and any(x.get('gateway')==src[0].split('%')[0] for x in read('route','show','default','proto','ra')),'SLAAC/route')
ip=ips[0]
if mode=='ra-stateless':
    with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as sock:
        sock.bind(('::',546))
        sock.settimeout(5)
        tx=os.urandom(3)
        sock.sendto(bytes([11])+tx+opt(8,bytes(2))+opt(6,bytes([0,23])),('ff02::1:2',547,0,idx))
        data,peer=sock.recvfrom(4096)
        need(data[:4]==bytes([7])+tx and peer[1]==547,'stateless reply')
        buf=data[4:]
        opts={}
        while buf:
            k,n=struct.unpack('!HH',buf[:4])
            need(len(buf)>=4+n,'DHCP option length')
            opts[k]=buf[4:4+n]
            buf=buf[4+n:]
        need(3 not in opts and 23 in opts,'IA_NA or missing resolver')
        resolver=str(ipaddress.IPv6Address(opts[23][:16]))
        print('INFORMATION_REPLY_NO_IA_PASS')
else:
    need('fd42:41::1' in servers,'missing RDNSS')
    resolver=servers[0]
need(resolver=='fd42:41::1','resolver')
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as dns:
    dns.settimeout(4)
    dns.bind((str(ip),0))
    dns.connect((resolver,53))
    q = bytes.fromhex('0773657276696365047465737400001c0001')
    tx = os.urandom(2)
    dns.send(tx + struct.pack('!5H',256,1,0,0,0) + q)
    data = dns.recv(4096)
    need(data[:2]==tx and data[2]&128 and data[3]&15==0 and data[4:8]==bytes.fromhex('00010001') and data[12:12+len(q)]==q,'AAAA header')
    rr = data[12+len(q):]
    need(rr[:6]==bytes.fromhex('c00c001c0001') and rr[10:12]==bytes.fromhex('0010') and rr[12:28]==ipaddress.IPv6Address('fd42:41::77').packed,'AAAA record')

print('SLAAC_DNS_PASS',mode)
if mode=='ra-stateless': print('OPTION23_PASS',resolver,'fd42:41::77')
PY
  if [[ "$CELL" == ra-stateless ]]; then
    # Second router advertises DNS only via RA after the Information Reply.
    extra="r2-extra-$$"
    sudo ip netns add "$extra"
    aux+=("$extra")
    sudo ip -n "$extra" link set lo up
    sudo ip -n "$extra" link add alt0 type veth peer name alt1 netns "$NS_BR"
    sudo ip -n "$NS_BR" link set alt1 master br0
    sudo ip -n "$NS_BR" link set alt1 up
    sudo ip -n "$extra" link set alt0 up
    sudo ip -n "$extra" -6 addr add fd42:41::2/64 dev alt0 nodad
    sleep 3
    sudo ip netns exec "$extra" dnsmasq --no-daemon --conf-file=/dev/null --interface=alt0 --except-interface=lo --bind-interfaces --no-hosts --no-resolv --enable-ra --dhcp-range=fd42:41::,ra-only,64,5m --dhcp-option=option6:dns-server,[fd42:41::2] --host-record=service.test,fd42:41::88 &
    sleep 1
    sudo ip netns exec "$NS_STA" python3 -u - <<'PY'
import ipaddress,json,os,socket,struct,subprocess,sys,time
def need(test,reason):
    if not test: raise SystemExit(reason)
idx=socket.if_nametoindex('sta0')
def read(*args):
    return json.loads(subprocess.check_output(['ip','-j','-6',*args]))
def opt(k,v): return struct.pack('!HH',k,len(v))+v
with socket.socket(socket.AF_INET6,socket.SOCK_RAW,socket.IPPROTO_ICMPV6) as rs:
    rs.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_HOPS,255)
    rs.settimeout(10)
    rs.sendto(bytes([133])+bytes(7),('ff02::2',0,0,idx))
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        ra,src=rs.recvfrom(4096)
        if ra[0]!=134 or ra[5]&192: continue
        buf=ra[16:]
        servers=[]
        while buf:
            n=buf[1]*8
            need(0<n<=len(buf),'option length')
            if buf[0]==25 and int.from_bytes(buf[4:8],'big')>0:
                servers.extend(str(ipaddress.IPv6Address(buf[i:i+16])) for i in range(8,n,16))
            buf=buf[n:]
        if servers==['fd42:41::2']: break
    else: raise SystemExit('second RDNSS missing')
resolver=servers[0]
ip=next(a['local'] for a in read('addr','show','dev','sta0')[0]['addr_info'] if a['scope']=='global' and not a.get('tentative'))
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as dns:
    dns.settimeout(4)
    dns.bind((str(ip),0))
    dns.connect((resolver,53))
    q = bytes.fromhex('0773657276696365047465737400001c0001')
    tx = os.urandom(2)
    dns.send(tx + struct.pack('!5H',256,1,0,0,0) + q)
    data = dns.recv(4096)
    need(data[:2]==tx and data[2]&128 and data[3]&15==0 and data[4:8]==bytes.fromhex('00010001') and data[12:12+len(q)]==q,'AAAA header')
    rr = data[12+len(q):]
    need(rr[:6]==bytes.fromhex('c00c001c0001') and rr[10:12]==bytes.fromhex('0010') and rr[12:28]==ipaddress.IPv6Address('fd42:41::88').packed,'AAAA record')
print('RDNSS_DIFFERENTIAL_PASS',resolver,'fd42:41::88')
PY
    for first in 1 2; do
      sudo ip netns exec "$NS_STA" python3 -u - "$first" <<'PY' > "$TMP/order"
import ipaddress,json,os,socket,struct,subprocess,sys,time
def need(test,reason):
    if not test: raise SystemExit(reason)
idx=socket.if_nametoindex('sta0')
def read(*args):
    return json.loads(subprocess.check_output(['ip','-j','-6',*args]))
def opt(k,v): return struct.pack('!HH',k,len(v))+v

def via_ra():
    with socket.socket(socket.AF_INET6,socket.SOCK_RAW,socket.IPPROTO_ICMPV6) as rs:
        rs.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_HOPS,255)
        rs.settimeout(10)
        rs.sendto(bytes([133])+bytes(7),('ff02::2',0,0,idx))
        deadline=time.monotonic()+15
        while time.monotonic()<deadline:
            ra,src=rs.recvfrom(4096)
            if ra[0]!=134 or ra[5]&192: continue
            buf=ra[16:]
            servers=[]
            while buf:
                n=buf[1]*8
                need(0<n<=len(buf),'option length')
                if buf[0]==25 and int.from_bytes(buf[4:8],'big')>0:
                    servers.extend(str(ipaddress.IPv6Address(buf[i:i+16])) for i in range(8,n,16))
                buf=buf[n:]
            if servers==['fd42:41::2']: break
        else: raise SystemExit('second RDNSS missing')
    return servers[0]
def via_info():
    with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as sock:
        sock.bind(('::',546))
        sock.settimeout(5)
        tx=os.urandom(3)
        sock.sendto(bytes([11])+tx+opt(8,bytes(2))+opt(6,bytes([0,23])),('ff02::1:2',547,0,idx))
        data,peer=sock.recvfrom(4096)
        need(data[:4]==bytes([7])+tx and peer[1]==547,'stateless reply')
        buf=data[4:]
        opts={}
        while buf:
            k,n=struct.unpack('!HH',buf[:4])
            need(len(buf)>=4+n,'DHCP option length')
            opts[k]=buf[4:4+n]
            buf=buf[4+n:]
        need(3 not in opts and 23 in opts,'IA_NA or missing resolver')
        resolver=str(ipaddress.IPv6Address(opts[23][:16]))

        return resolver
for source in ([via_info,via_ra] if sys.argv[1]=='1' else [via_ra,via_info]):
    print('nameserver',source())
PY
      cat "$TMP/order"
      sudo ip netns exec "$NS_STA" dnsmasq --no-daemon --conf-file=/dev/null --interface=lo --bind-interfaces --no-hosts --resolv-file="$TMP/order" --strict-order --log-queries --min-cache-ttl=30 --port="530$first" >"$TMP/query" 2>&1 &
      sleep 1
      sudo ip netns exec "$NS_STA" python3 - "$first" <<'PY'
import os,socket,ipaddress,struct,sys
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    s.settimeout(4)
    s.connect(('127.0.0.1',5300+int(sys.argv[1])))
    for i in range(2):
        tx=os.urandom(2)
        q=bytes.fromhex('0773657276696365047465737400001c0001')
        s.send(tx+struct.pack('!5H',256,1,0,0,0)+q)
        data=s.recv(4096)
        answer=ipaddress.IPv6Address(data[-16:])
        print('DNS_RESULT',i,answer)
        if data[:2]!=tx or data[12:12+len(q)]!=q or str(answer)!=('fd42:41::77' if sys.argv[1]=='1' else 'fd42:41::88'): raise SystemExit(1)
PY
      cat "$TMP/query"
      grep -F "forwarded service.test to fd42:41::$first" "$TMP/query"
      grep -F 'cached service.test' "$TMP/query"
      echo "CACHE_PASS $first"
    done
    for first in 1 2; do
      printf 'nameserver fd42:41::%s\nnameserver fd42:41::%s\noptions attempts:1 timeout:2\n' "$first" "$((3-first))" > "$TMP/order"
      sudo ip netns exec "$NS_STA" unshare -m --propagation private bash -ec '
        mount --bind "$1" /etc/resolv.conf
        getent -s dns ahostsv6 service.test.
      ' _ "$TMP/order" > "$TMP/answers"
      cat "$TMP/answers"
      expected=77
      if [[ "$first" == 2 ]]; then expected=88; fi
      test "$(awk '{print $1}' "$TMP/answers" | sort -u)" = "fd42:41::$expected"
      echo "GLIBC_PASS $first"
    done
  fi
  exit 0
fi

UDHCPC_SCRIPT="$PWD/qualification/network_r2_l2bridge/udhcpc-hook.sh"
# GitHub contents API stores new files as 0644; udhcpc execs its -s hook directly.
# Make the reviewed synthetic hook executable in this disposable checkout.
chmod 0755 "$UDHCPC_SCRIPT"
test -x "$UDHCPC_SCRIPT"
sudo ip netns exec "$NS_STA" busybox udhcpc -q -n -t 6 -T 1 -i sta0 -s "$UDHCPC_SCRIPT"
echo "Client link IPv4 after DHCP (isolated, synthetic):"
sudo ip -n "$NS_STA" -4 -o addr show dev sta0
echo "Client routes after DHCP (isolated, synthetic):"
sudo ip -n "$NS_STA" route show
sudo ip -n "$NS_STA" -4 -o addr show dev sta0 | grep -Eq '198\.18\.41\.1[0-2][0-9]/24'
sudo ip -n "$NS_STA" route show default | grep -q '198.18.41.1'
sudo ip netns exec "$NS_STA" ping -c 2 -W 2 198.18.41.1 >/dev/null
echo "REAL_KERNEL_BRIDGE_AND_UPSTREAM_DHCP_PASS"

# Distinguish an operational Ethernet link from correct bridge membership.
# Both ports stay administratively up throughout this reversible cell.
verify_membership() {
  sudo ip netns exec "$NS_BR" python3 - "$1" <<'PY'
import json, subprocess, sys
def read(*cmd):
    return json.loads(subprocess.check_output(cmd))
expected = {"up0": "br0"}
if sys.argv[1] != "none":
    expected["down0"] = sys.argv[1]
links = read("ip", "-j", "-d", "link", "show")
members = read("bridge", "-j", "link", "show")
ports = {x["ifname"]: x for x in links if x["ifname"] in ("up0","down0")}
if len(ports) != 2 or any(not {"UP","LOWER_UP"} <= set(x["flags"]) for x in ports.values()):
    raise SystemExit("lost link while testing membership")
for rows in (links, members):
    actual = {x["ifname"]:x["master"] for x in rows if "master" in x}
    if actual != expected:
        raise SystemExit("membership mismatch: "+repr(actual))
print("NATIVE_MEMBERSHIP", sys.argv[1], "BOTH_LINKS_UP")
PY
}
sudo ip -n "$NS_BR" link add br1 type bridge
sudo ip -n "$NS_BR" link set br1 up
for mode in br0 none br1 br0; do
  if [ "$mode" = none ]; then
    sudo ip -n "$NS_BR" link set down0 nomaster
  else
    sudo ip -n "$NS_BR" link set down0 master "$mode"
  fi
  verify_membership "$mode"
  rc=0
  sudo ip netns exec "$NS_STA" ping -c 1 -W 2 198.18.41.1 >/dev/null || rc=$?
  want=1
  if [ "$mode" = br0 ]; then want=0; fi
  test "$rc" = "$want"
  echo "MEMBERSHIP_PATH $mode ping_exit=$rc"
done
sudo ip -n "$NS_BR" link del br1
echo "MEMBERSHIP_RECOVERY_PASS"

verify_dns() {
  sudo ip netns exec "$NS_STA" python3 - <<'PY'
import socket, struct
# One IPv4 A question inside the synthetic topology.
q = b'\x07service\x04test\x00\x00\x01\x00\x01'
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    client.settimeout(4)
    client.connect(('198.18.41.1', 53))
    client.send(struct.pack('!6H', 1234, 256, 1, 0, 0, 0) + q)
    data = client.recv(4096)
ident, flags, questions, answers, _, _ = struct.unpack('!6H', data[:12])
if (ident, flags & 0x820f, questions, answers) != (1234, 0x8000, 1, 1) or data[12:12+len(q)] != q:
    raise SystemExit("unexpected DNS response header or question")
answer = data[12+len(q):]
if answer.startswith(b'\xc0\x0c'):
    answer = answer[2:]
elif answer.startswith(q[:-4]):
    answer = answer[len(q)-4:]
else:
    raise SystemExit("unexpected answer name")
kind, cls, ttl, size = struct.unpack('!HHIH', answer[:10])
if (kind, cls, size, answer[10:14]) != (1, 1, 4, socket.inet_aton('198.18.41.77')):
    raise SystemExit("unexpected DNS A record")
PY
  echo "ISOLATED_DNS_PASS $1"
}
verify_dns initial

# Reversible synthetic link fault; failed ping is expected and MUST be observed.
sudo ip -n "$NS_BR" link set down0 down
if sudo ip netns exec "$NS_STA" ping -c 1 -W 1 198.18.41.1 >/dev/null 2>&1; then
  echo "ERROR: disconnected client incorrectly retained dataplane connectivity" >&2
  exit 1
fi
echo "EXPECTED_LINK_FAILURE_OBSERVED"
sudo ip -n "$NS_BR" link set down0 up
sleep 1
sudo ip netns exec "$NS_STA" ping -c 2 -W 2 198.18.41.1 >/dev/null
echo "RECONNECT_RECOVERY_PASS"

# A retained address can mask failure of the DHCP path after recovery.
acks=$(sudo grep -c 'DHCPACK(rtr0)' "$TMP/dnsmasq.log")
sudo ip -n "$NS_STA" -4 addr flush dev sta0
test -z "$(sudo ip -n "$NS_STA" -4 -o addr show dev sta0)"
test -z "$(sudo ip -n "$NS_STA" -4 route show default)"
sudo ip netns exec "$NS_STA" busybox udhcpc -q -n -t 6 -T 1 -i sta0 -s "$UDHCPC_SCRIPT"
test "$(sudo grep -c 'DHCPACK(rtr0)' "$TMP/dnsmasq.log")" -gt "$acks"
sudo ip -n "$NS_STA" -4 -o addr show dev sta0 | grep -Eq '198[.]18[.]41[.](10[0-9]|11[0-9]|120)/24'
sudo ip -n "$NS_STA" -4 route show default | grep -Fq 'default via 198.18.41.1 dev sta0'
sudo ip netns exec "$NS_STA" ping -c 1 -W 2 198.18.41.1 >/dev/null
echo "FRESH_DHCP_AFTER_LINK_RECOVERY_PASS"
verify_dns reacquired

# Each cycle starts without a default route or global client address.
v6_cycle() {
  local phase=$1 route
  if [[ "$phase" != expired ]]; then
    sudo ip -n "$NS_STA" link set sta0 down
    sudo ip -n "$NS_STA" -6 addr flush dev sta0 scope global
    sudo ip -n "$NS_STA" -6 route flush default
    test -z "$(sudo ip -n "$NS_STA" -6 route show default)"
    test -z "$(sudo ip -n "$NS_STA" -6 addr show dev sta0 scope global)"
    sudo ip -n "$NS_STA" link set sta0 up
  fi

  for i in {1..25}; do
    route=$(sudo ip -n "$NS_STA" -6 route show default dev sta0 proto ra)
    if [[ "$route" == "default via fe80:"* ]]; then break; fi
    sleep 1
  done
  [[ "$route" == "default via fe80:"* ]]
  echo "RA_DEFAULT_PASS $phase"
  # A route can precede usable local address selection.
  sudo ip netns exec "$NS_STA" python3 -u - "$phase" <<'PY'
import json,socket,subprocess,sys,time
start=time.monotonic()
last=None
while time.monotonic()-start<10:
    rows=json.loads(subprocess.check_output(['ip','-j','-6','addr','show','dev','sta0']))
    link=[a for r in rows for a in r['addr_info'] if a['scope']=='link']
    state='absent' if not link else 'tentative' if link[0].get('tentative') else 'ready'
    if any(a.get('dadfailed') for a in link): raise SystemExit('DAD failed')
    if state!=last:
        print('LINKLOCAL',sys.argv[1],state,round(time.monotonic()-start,3))
        last=state
    if state=='ready':
        with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as probe:
            probe.connect(('ff02::1:2',547,0,socket.if_nametoindex('sta0')))
            if not probe.getsockname()[0].startswith('fe80:'): raise SystemExit('unexpected source')
        print('SOURCE_SELECTED',sys.argv[1])
        break
    time.sleep(.15)
else: raise SystemExit('no usable address before deadline')
PY
  sudo ip netns exec "$NS_STA" python3 - "$phase" "$TMP/grant" <<'PY'
import ipaddress, os, socket, struct, subprocess, sys, time, json
def need(test, reason):
    if not test:
        raise SystemExit(reason)
def opt(code, val):
    return struct.pack('!HH', code, len(val)) + val
def options(buf):
    out = {}
    while buf:
        k, n = struct.unpack('!HH', buf[:4])
        need(len(buf) >= n+4, 'short option')
        out[k] = buf[4:n+4]
        buf = buf[4+n:]
    return out
phase = sys.argv[1]
iface = socket.if_nametoindex('sta0')
client = struct.pack('!HH', 3, 1) + bytes.fromhex('020000000012')
ia = struct.pack('!III', 17, 0, 0)
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
    sock.bind(('::', 546))
    sock.settimeout(4)
    def exchange(kind, extra):
        tx = os.urandom(3)
        query = bytes([kind])+tx+opt(1,client)+opt(8,bytes(2))+opt(6,struct.pack('!H',23))+extra
        sock.sendto(query, ('ff02::1:2',547,0,iface))
        data, peer = sock.recvfrom(4096)
        need(peer[1]==547 and data[:4]==bytes([kind+1 if kind==1 else 7])+tx, 'unexpected DHCPv6 response')
        reply = options(data[4:])
        need(reply[1]==client and reply[3][:4]==ia[:4], 'wrong client or IA')
        return reply
    adv = exchange(1,opt(3,ia))
    offered = options(adv[3][12:])[5]
    rep = exchange(3,opt(2,adv[2])+opt(3,ia+opt(5,offered)))
    addr = options(rep[3][12:])[5]
    ip = ipaddress.IPv6Address(addr[:16])
    need(rep[2]==adv[2] and addr[:16]==offered[:16] and int.from_bytes(addr[20:24],'big')>0, 'lease mismatch')
    need(ipaddress.IPv6Address('fd42:41::100') <= ip <= ipaddress.IPv6Address('fd42:41::120'), 'pool')
    resolver = str(ipaddress.IPv6Address(rep[23][:16]))
    need(resolver=='fd42:41::1','unexpected resolver')
    print('DHCPV6_REPLY_AND_DNS_OPTION_PASS',phase)
preferred,valid=struct.unpack('!II',addr[16:24])
t1,t2=struct.unpack('!II',rep[3][4:12])
print('GRANT',phase,t1,t2,preferred,valid)
need(0<t1<t2<valid<=200 and 0<preferred<=valid,'lease timers')
start=time.monotonic()
subprocess.run(['ip','-6','addr','replace',str(ip)+'/64','dev','sta0','nodad','valid_lft',str(valid),'preferred_lft',str(preferred)], check=True)
print('INSTALL_ACK_SECONDS',time.monotonic()-start)
with open(sys.argv[2],'w') as f:
    json.dump([start,t1,t2,valid,str(ip),client.hex(),rep[2].hex(),iface],f)
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as dns:
    dns.settimeout(4)
    dns.bind((str(ip),0))
    dns.connect((resolver,53))
    q = bytes.fromhex('0773657276696365047465737400001c0001')
    tx = os.urandom(2)
    dns.send(tx + struct.pack('!5H',256,1,0,0,0) + q)
    data = dns.recv(4096)
    need(data[:2]==tx and data[2]&128 and data[3]&15==0 and data[4:8]==bytes.fromhex('00010001') and data[12:12+len(q)]==q,'AAAA header')
    rr = data[12+len(q):]
    need(rr[:6]==bytes.fromhex('c00c001c0001') and rr[10:12]==bytes.fromhex('0010') and rr[12:28]==ipaddress.IPv6Address('fd42:41::77').packed,'AAAA record')
    print('LEASE_BOUND_AAAA_PASS',phase)
PY
}
# Controlled slow address readiness independently of RA arrival.
sudo ip netns exec "$NS_STA" sysctl -qw net.ipv6.conf.sta0.dad_transmits=3
v6_cycle initial
sudo ip -n "$NS_BR" link set down0 down
rc=0
sudo ip netns exec "$NS_STA" ping -6 -c 1 -W 2 fd42:41::1 >/dev/null || rc=$?
test "$rc" -ne 0
sudo ip -n "$NS_BR" link set down0 up
v6_cycle recovery
sudo ip netns exec "$NS_STA" ping -6 -c 1 -W 2 fd42:41::1

# A reversible bridge-only fault with the client untouched.
snapshot() {
  sudo ip -n "$NS_STA" -j link show dev sta0 | python3 -c 'import json,sys; x=json.load(sys.stdin)[0]; print(x["ifindex"],"LOWER_UP" in x["flags"],"UP" in x["flags"])'
  sudo ip -n "$NS_STA" -6 -o addr show dev sta0 scope global | awk '{print $4}'
  sudo ip -n "$NS_STA" -6 route show default proto ra | awk '{print $3}'
}
before=$(snapshot)
grep -q 'True True' <<<"$before"
sudo ip -n "$NS_BR" link set down0 nomaster
verify_membership none
rc=0
sudo ip netns exec "$NS_STA" ping -6 -c 1 -W 2 fd42:41::1 >/dev/null || rc=$?
test "$rc" = 1
test "$(snapshot)" = "$before"
echo "RETAINED_STATE_PATH_LOSS_PASS"
sudo ip -n "$NS_BR" link set down0 master br0
verify_membership br0
sudo ip netns exec "$NS_STA" ping -6 -c 2 -W 3 fd42:41::1
sudo ip netns exec "$NS_STA" python3 - <<'PY'
import socket,struct,subprocess,ipaddress,os
def need(test,reason):
    if not test: raise SystemExit(reason)
ip=subprocess.check_output(['ip','-6','-o','addr','show','dev','sta0','scope','global']).decode().split()[3].split('/')[0]
resolver='fd42:41::1'
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as dns:
    dns.settimeout(4)
    dns.bind((str(ip),0))
    dns.connect((resolver,53))
    q = bytes.fromhex('0773657276696365047465737400001c0001')
    tx = os.urandom(2)
    dns.send(tx + struct.pack('!5H',256,1,0,0,0) + q)
    data = dns.recv(4096)
    need(data[:2]==tx and data[2]&128 and data[3]&15==0 and data[4:8]==bytes.fromhex('00010001') and data[12:12+len(q)]==q,'AAAA header')
    rr = data[12+len(q):]
    need(rr[:6]==bytes.fromhex('c00c001c0001') and rr[10:12]==bytes.fromhex('0010') and rr[12:28]==ipaddress.IPv6Address('fd42:41::77').packed,'AAAA record')

PY
test "$(snapshot)" = "$before"
echo "NO_CLIENT_RESET_AAAA_RECOVERY_PASS"
sudo ip -n "$NS_BR" link set down0 nomaster
verify_membership none
sudo ip netns exec "$NS_STA" python3 -u - "$TMP/grant" <<'PY'
import os,json,time,socket,struct,subprocess,sys,errno
def need(test, reason):
    if not test:
        raise SystemExit(reason)
def opt(code, val):
    return struct.pack('!HH', code, len(val)) + val
start,t1,t2,valid,ip,client,server,idx=json.load(open(sys.argv[1]))
def elapsed(): return time.monotonic()-start
def present():
    row=json.loads(subprocess.check_output(['ip','-j','-6','addr','show','dev','sta0']))[0]
    need(row['ifindex']==idx and {'UP','LOWER_UP'}<=set(row['flags']),'carrier changed')
    return any(a['local']==ip for a in row['addr_info'])
ia=struct.pack('!III',17,0,0)+opt(5,socket.inet_pton(socket.AF_INET6,ip)+bytes(8))
with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as sock:
    sock.bind(('::',546))
    sock.settimeout(3)
    for when,kind,label in [(t1,5,'RENEW'),(t2,6,'REBIND')]:
        need(elapsed()<when,'missed timer')
        time.sleep(max(0,when-elapsed()))
        need(present(),'premature loss')
        msg=bytes([kind])+os.urandom(3)+opt(1,bytes.fromhex(client))+opt(8,bytes(2))+opt(3,ia)
        if kind==5: msg+=opt(2,bytes.fromhex(server))
        print('SEND',label,round(elapsed(),3))
        sock.sendto(msg,('ff02::1:2',547,0,idx))
        try: sock.recvfrom(4096)
        except socket.timeout: print(label+'_TIMEOUT')
        else: raise SystemExit('unexpected traffic during isolation')
# Measure userspace receipt, not the kernel's internal deletion timestamp.
import select
def deleted(buf, index, target):
    while buf:
        size,kind=struct.unpack_from('=IH',buf)
        need(16<=size<=len(buf),'netlink length')
        msg,buf=buf[:size],buf[(size+3)&~3:]
        if kind!=21: continue  # RTM_DELADDR
        family,_,_,_,dev=struct.unpack_from('=BBBBI',msg,16)
        if family!=socket.AF_INET6 or dev!=index: continue
        attrs=msg[24:]
        while attrs:
            n,key=struct.unpack_from('=HH',attrs)
            need(4<=n<=len(attrs),'attribute length')
            if key in (1,2) and attrs[4:n]==target: return True
            attrs=attrs[(n+3)&~3:]
    return False

def usable():
    with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as probe:
        try: probe.bind((ip,0))
        except OSError as e:
            need(e.errno==errno.EADDRNOTAVAIL,'unexpected bind failure')
            return False
    return True

target=socket.inet_pton(socket.AF_INET6,ip)
with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,socket.NETLINK_ROUTE) as events:
    events.bind((0,0x100))  # RTMGRP_IPV6_IFADDR
    need(present() and usable(),'missing pre-expiry control')
    removed=denied=observed=None
    last_ok=elapsed()
    next_poll=last_ok
    while None in (removed,denied,observed):
        need(elapsed()<valid+12,'incomplete expiry trace')
        if select.select([events],[],[],.025)[0]:
            data,peer=events.recvfrom(65536)
            received=elapsed()
            if peer[0]==0 and deleted(data,idx,target):
                removed=received
                print('DELADDR_RECEIVED',round(removed,4))
        sample=elapsed()
        if usable():
            need(denied is None,'unexpected address return')
            last_ok=sample
        elif denied is None:
            denied=elapsed()
            print('BIND_WINDOW',round(last_ok,4),round(denied,4))
        if observed is None and elapsed()>=next_poll:
            if not present(): observed=elapsed()
            next_poll=elapsed()+.25
print('REMOVAL_SECONDS',round(observed,4))
print('EXPIRY_DELTAS',json.dumps(dict(valid=valid,last_bind=last_ok,first_denial=denied,
      event_receipt=removed,poll_absent=observed,poll_minus_event=observed-removed)))
need(min(removed,denied,observed)>=valid-1,'early loss')
need(denied-last_ok<.5,'insufficient sampling resolution')
print('EXPIRY_CORRELATION_PASS')
with socket.socket(socket.AF_INET6,socket.SOCK_DGRAM) as probe:
    try: probe.bind((ip,0))
    except OSError as e: need(e.errno==errno.EADDRNOTAVAIL,'wrong bind error')
    else: raise SystemExit('expired address usable')
print('EXPIRED_SOURCE_REJECTED')
PY
verify_membership none
sudo ip -n "$NS_BR" link set down0 master br0
verify_membership br0
v6_cycle expired
test "$(snapshot | sed -n 1p)" = "${before%%$'\n'*}"

# Only derived, public-safe observations are retained. This is NOT product admission.
[[ "$CELL" == managed ]] || exit 0
cat > "$OUTPUT" <<'JSON'
{
  "ra_dhcpv6_aaaa_reacquired": true,
  "mode": "disposable-linux-netns-kernel-bridge",
  "source": "generic-public-safe-research",
  "synthetic": true,
  "bridge_l2_test_executed": true,
  "single_upstream_dhcp_observed": true,
  "client_dhcp_lease_observed": true,
  "client_gateway_reachable": true,
  "port_membership_loss_and_recovery_with_carrier": true,
  "link_down_failure_observed": true,
  "link_up_recovery_observed": true,
  "fresh_dhcp_ack_and_dns_after_recovery": true,
  "ap_ipv4_forwarding_disabled": true,
  "real_wrt_device_tested": false,
  "real_fritz_device_tested": false,
  "real_wifi_roaming_tested": false,
  "native_mesh_membership_proven": false,
  "private_source_used": false,
  "owner_physical_permission_used": false
}
JSON
