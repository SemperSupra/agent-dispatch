#!/usr/bin/env python3
"""Boot hash-pinned public generic OpenWrt in a disposable, disconnected QEMU lab."""
import os, re, select, subprocess, sys, time
from pathlib import Path
image, out = map(Path, sys.argv[1:])
out.mkdir(parents=True, exist_ok=True)
up, bridge = f'ow-up-{os.getpid()}', f'ow-br-{os.getpid()}'
namespaces = []
children = []
dns_path = out / 'upstream.log'
pool = {f'2001:db8:41::{i:x}' for i in range(0x100, 0x121)}

def run(*a, **kw):
    return subprocess.run(a, check=True, text=True, **kw)

def ip(ns, *a):
    return run('ip', '-n', ns, *a)

def output(*a):
    return subprocess.check_output(a, text=True)

def need(x, why):
    if not x:
        raise RuntimeError(why)

def now():
    return round(time.monotonic(), 4)

try:
    for ns in (up, bridge):
        run('ip', 'netns', 'add', ns)
        namespaces.append(ns)
        ip(ns, 'link', 'set', 'lo', 'up')
    ip(up, 'link', 'add', 'rtr0', 'type', 'veth', 'peer', 'name', 'uplink0', 'netns', bridge)
    ip(up, 'addr', 'add', '198.18.41.1/24', 'dev', 'rtr0')
    ip(up, '-6', 'addr', 'add', '2001:db8:41::1/64', 'dev', 'rtr0', 'nodad')
    ip(up, 'link', 'set', 'rtr0', 'up')
    run('ip', 'netns', 'exec', up, 'sysctl', '-qw', 'net.ipv6.conf.all.forwarding=1')
    ip(bridge, 'link', 'add', 'br0', 'type', 'bridge')
    ip(bridge, 'link', 'set', 'uplink0', 'master', 'br0')
    ip(bridge, 'link', 'set', 'uplink0', 'up')
    run('ip', 'netns', 'exec', bridge, 'ip', 'tuntap', 'add', 'dev', 'tap0', 'mode', 'tap')
    ip(bridge, 'link', 'set', 'tap0', 'master', 'br0')
    ip(bridge, 'link', 'set', 'tap0', 'up')
    ip(bridge, 'link', 'set', 'br0', 'up')
    for ns in namespaces:
        for family in ('-4', '-6'):
            need(not output('ip', '-n', ns, family, 'route', 'show', 'default').strip(), 'unexpected default route')
    print('ISOLATED_NO_EXTERNAL_ROUTE', flush=True)
    time.sleep(2)
    with dns_path.open('w') as log:
        dns = subprocess.Popen(['ip','netns','exec',up,'dnsmasq','--no-daemon','--conf-file=/dev/null',
            '--interface=rtr0','--bind-interfaces','--except-interface=lo','--no-hosts','--no-resolv',
            '--log-dhcp','--log-queries','--enable-ra','--host-record=service.test,2001:db8:41::77',
            '--dhcp-range=2001:db8:41::100,2001:db8:41::120,64,2m','--dhcp-option=option6:dns-server,[2001:db8:41::1]',
            '--dhcp-range=198.18.41.100,198.18.41.120,255.255.255.0,2m',
            '--dhcp-leasefile='+str(out/'leases')],stdout=log,stderr=subprocess.STDOUT)
        children.append(dns)
    time.sleep(1)
    need(dns.poll() is None, 'fixture DHCP service startup')
    qemu = subprocess.Popen(['ip','netns','exec',bridge,'qemu-system-x86_64',
        '-accel','tcg','-m','512','-smp','1','-display','none','-monitor','none','-serial','stdio',
        '-no-reboot','-snapshot','-drive',f'file={image},if=ide,format=raw',
        '-netdev','hubport,id=lan,hubid=0','-device','e1000,netdev=lan',
        '-netdev','tap,id=wan,ifname=tap0,script=no,downscript=no','-device','e1000,netdev=wan'],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    children.append(qemu)
    buf=b''
    count=0
    def pump(wait):
        global buf
        need(qemu.poll() is None, 'QEMU exited')
        if select.select([qemu.stdout],[],[],wait)[0]:
            data=os.read(qemu.stdout.fileno(),65536)
            need(data, 'serial EOF')
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
            buf+=data
    def send(s):
        qemu.stdin.write(s.encode())
        qemu.stdin.flush()
    deadline=time.monotonic()+100
    while b'root@OpenWrt' not in buf:
        need(time.monotonic()<deadline,'serial shell startup deadline')
        pump(1)
        if b'activate this console' in buf:
            send('\n')
            time.sleep(.5)
    print('\nGUEST_CONSOLE_READY',flush=True)
    def guest(cmd,timeout=12):
        global buf,count
        count+=1
        token=f'__CELL_DONE_{count}_'
        buf=b''
        send(cmd+"; printf '\\n"+token+"%s__\\n' \"$?\"\n")
        pattern=re.compile(rb'(?:^|\r?\n)'+token.encode()+rb'(\d+)__\r?\n')
        deadline=time.monotonic()+timeout
        start=now()
        while not (m:=pattern.search(buf)):
            need(time.monotonic()<deadline,'guest command deadline')
            pump(.25)
        end=now()
        need(m[1]==b'0','guest invocation status '+m[1].decode())
        print('SERIAL_WINDOW',start,end,flush=True)
        return buf[:m.start()].decode(errors='replace').replace('\r','')
    board=guest("cat /etc/openwrt_release; ip link show eth1")
    need('24.10.2' in board and 'eth1' in board,'guest version/NIC')
    print('GUEST_VERSION_PASS',flush=True)

    def state():
        sample=guest("p=$(pidof odhcp6c); set -- $p; "
            "if [ \"$#\" = 1 ]; then printf 'CLIENT_STATE %s %s %s %s\\n' \"$1\" "
            "\"$(awk '{print $22}' /proc/$1/stat)\" \"$(cat /sys/class/net/eth1/carrier)\" \"$(cat /sys/class/net/eth1/ifindex)\"; fi; "
            "cat /proc/uptime; ip -6 addr show dev eth1")
        match=re.search(r'^CLIENT_STATE (\d+) (\d+) (\d+) (\d+)\s*$',sample,re.M)
        addr=re.findall(r'inet6 (2001:db8:41::[0-9a-f]+)/\d+[^\n]*',sample)
        found=[x for x in addr if x in pool]
        need(len(found)<=1, 'ambiguous lease address')
        return (match.groups() if match else None), (found[0] if found else None)

    start=time.monotonic()
    while True:
        identity, address=state()
        if identity and address: break
        need(time.monotonic()-start<45,'HOLD_NATIVE_LEASE')
        time.sleep(1)
    need(identity[2]=='1','guest carrier not up')
    print('GUEST_LEASE_READY',now(),address,identity,flush=True)
    info=guest('ifstatus wan6')
    need('2001:db8:41::1' in info,'native DNS option missing')
    def dns_check(address,phase):
        guest('ip -6 addr show; ip -6 route show; ip -6 route get 2001:db8:41::1 || true; ip -6 route get 2001:db8:41::1 from '+address+' || true')
        checkpoint=dns_path.stat().st_size
        result=guest('nslookup service.test 2001:db8:41::1; rc=$?; echo DNS_COMMAND_EXIT $rc; true')
        with dns_path.open() as f:
            f.seek(checkpoint)
            trace=f.read()
        peers=re.findall(r'query\[AAAA\] service.test from (\S+)',trace)
        print('DNS_SOURCE_OBSERVED',phase,address,peers,flush=True)
        need(peers and set(peers)=={address},'HOLD_DNS_SOURCE_IDENTITY')
        need('2001:db8:41::77' in result and re.search(r'^DNS_COMMAND_EXIT 0\s*
        print('NATIVE_DNS_PASS',phase,address,flush=True)
    dns_check(address,'initial')
    ip(bridge,'link','set','tap0','nomaster')
    need('master br0' not in output('ip','-n',bridge,'-o','link','show','tap0'),'membership fault missing')
    print('DETACHED',now(),flush=True)
    start=time.monotonic()
    while True:
        ident, seen=state()
        need(ident==identity,'HOLD_CLIENT_IDENTITY_OR_CARRIER')
        if seen is None:
            print('GUEST_LEASE_ABSENT',now(),flush=True)
            break
        need(seen==address and time.monotonic()-start<150,'HOLD_EXPIRY')
        time.sleep(1)
    # No manual lease or interface reset.
    ip(bridge,'link','set','tap0','master','br0')
    need('master br0' in output('ip','-n',bridge,'-o','link','show','tap0'),'membership restore missing')
    print('RESTORED',now(),flush=True)
    start=time.monotonic()
    while True:
        ident, again=state()
        need(ident==identity,'HOLD_CLIENT_IDENTITY_OR_CARRIER')
        if again: break
        need(time.monotonic()-start<90,'HOLD_AUTOMATIC_REACQUISITION')
        time.sleep(1)
    print('GUEST_LEASE_REACQUIRED',now(),again,flush=True)
    dns_check(again,'recovered')
    guest('logread -e odhcp6c || true')
    print('NATIVE_RECOVERY_PASS',flush=True)
finally:
    for child in reversed(children):
        if child.poll() is None:
            child.terminate()
            try: child.wait(timeout=5)
            except subprocess.TimeoutExpired: child.kill(); child.wait()
    for ns in reversed(namespaces):
        subprocess.run(['ip','netns','del',ns],check=False)
    if dns_path.exists():
        print('UPSTREAM_LOG',flush=True)
        print(dns_path.read_text(),flush=True)
,result,re.M),'guest AAAA missing')
        print('NATIVE_DNS_PASS',phase,address,flush=True)
    dns_check(address,'initial')
    ip(bridge,'link','set','tap0','nomaster')
    need('master br0' not in output('ip','-n',bridge,'-o','link','show','tap0'),'membership fault missing')
    print('DETACHED',now(),flush=True)
    start=time.monotonic()
    while True:
        ident, seen=state()
        need(ident==identity,'HOLD_CLIENT_IDENTITY_OR_CARRIER')
        if seen is None:
            print('GUEST_LEASE_ABSENT',now(),flush=True)
            break
        need(seen==address and time.monotonic()-start<150,'HOLD_EXPIRY')
        time.sleep(1)
    # No manual lease or interface reset.
    ip(bridge,'link','set','tap0','master','br0')
    need('master br0' in output('ip','-n',bridge,'-o','link','show','tap0'),'membership restore missing')
    print('RESTORED',now(),flush=True)
    start=time.monotonic()
    while True:
        ident, again=state()
        need(ident==identity,'HOLD_CLIENT_IDENTITY_OR_CARRIER')
        if again: break
        need(time.monotonic()-start<90,'HOLD_AUTOMATIC_REACQUISITION')
        time.sleep(1)
    print('GUEST_LEASE_REACQUIRED',now(),again,flush=True)
    dns_check(again,'recovered')
    guest('logread -e odhcp6c || true')
    print('NATIVE_RECOVERY_PASS',flush=True)
finally:
    for child in reversed(children):
        if child.poll() is None:
            child.terminate()
            try: child.wait(timeout=5)
            except subprocess.TimeoutExpired: child.kill(); child.wait()
    for ns in reversed(namespaces):
        subprocess.run(['ip','netns','del',ns],check=False)
    if dns_path.exists():
        print('UPSTREAM_LOG',flush=True)
        print(dns_path.read_text(),flush=True)
