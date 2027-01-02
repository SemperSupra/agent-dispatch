#!/usr/bin/env python3
"""Functional interfaces on an isolated public ARM reference machine."""
import hashlib, json, os, re, select, socket, subprocess, sys, tempfile, time
from pathlib import Path

mode, kernel_arg, out_arg = sys.argv[1:]
assert mode in ('storage','network','storage-pci','network-pci','flash')
kind=mode.split('-')[0]
bus='pci' if mode.endswith('-pci') else 'mmio'
transport='pci' if bus=='pci' else 'virtio_mmio'
kernel, out = Path(kernel_arg).resolve(), Path(out_arg).resolve()
out.mkdir(parents=True, exist_ok=True)
children = []
namespaces = []
qemu = None
work = tempfile.TemporaryDirectory(prefix='arm-reference-')
qmp_path = Path(work.name)/'monitor.sock'
buf = b''
count = 0

def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def run(*a, **kw):
    return subprocess.run(a, check=True, text=True, **kw)

def output(*a):
    return subprocess.check_output(a, text=True)

def ip(ns, *a):
    return run('ip','-n',ns,*a)

def now():
    return round(time.monotonic(),4)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def send(s):
    qemu.stdin.write(s.encode())
    qemu.stdin.flush()

def pump(wait):
    global buf
    need(qemu.poll() is None,'HOLD_QEMU_EXIT')
    if select.select([qemu.stdout],[],[],wait)[0]:
        chunk=os.read(qemu.stdout.fileno(),65536)
        need(chunk,'HOLD_SERIAL_EOF')
        sys.stdout.buffer.write(chunk)
        sys.stdout.buffer.flush()
        buf+=chunk

def guest(cmd, timeout=15):
    global buf,count
    count+=1
    token=f'__ARM_DONE_{count}_'
    buf=b''
    send(cmd+"; printf '\\n"+token+"%s__\\n' \"$?\"\n")
    pattern=re.compile(rb'(?:^|\r?\n)'+token.encode()+rb'(\d+)__\r?\n')
    deadline=time.monotonic()+timeout
    start=now()
    while not (m:=pattern.search(buf)):
        need(time.monotonic()<deadline,'HOLD_GUEST_COMMAND_TIMEOUT')
        pump(.25)
    need(m[1]==b'0','HOLD_GUEST_STATUS_'+m[1].decode())
    print('SERIAL_WINDOW',start,now(),flush=True)
    return buf[:m.start()].decode(errors='replace').replace('\r','')

def qmp(command, args=None):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.settimeout(8)
        s.connect(str(qmp_path))
        f=s.makefile('rwb',buffering=0)
        need('QMP' in json.loads(f.readline()),'HOLD_QMP_GREETING')
        def request(name,params=None):
            data={'execute':name,'id':name}
            if params is not None: data['arguments']=params
            f.write(json.dumps(data).encode()+b'\n')
            while True:
                result=json.loads(f.readline())
                if result.get('id')==name:
                    need('return' in result,'HOLD_QMP_'+str(result))
                    return result['return']
        request('qmp_capabilities')
        return request(command,args)

def irq(sample, match):
    return sum(int(m[1]) for m in re.finditer(r'^\s*\d+:\s+(\d+)\s+(.*)$',sample,re.M) if match(m[2]))

def markvalue(sample, key):
    rows=re.findall(r'^'+re.escape(key)+r' (\S+)\s*$',sample,re.M)
    need(len(rows)==1,'HOLD_SAMPLE_'+key)
    return rows[0]

try:
    args=['qemu-system-arm','-M','virt,gic-version=2','-cpu','cortex-a15','-accel','tcg',
          '-smp','1','-m','256','-display','none','-monitor','none','-serial','stdio',
          '-no-reboot','-qmp',f'unix:{qmp_path},server=on,wait=off',
          '-kernel',str(kernel),'-append','console=ttyAMA0']
    if kind=='storage':
        target=Path(work.name)/'data.raw'
        negative=Path(work.name)/'readonly.raw'
        initial=bytes((i%251 for i in range(4096)))+b'\xa5'*(8*1024*1024-4096)
        rodata=b'\x37'*(4*1024*1024)
        target.write_bytes(initial)
        negative.write_bytes(rodata)
        args+=['-nic','none','-drive',f'if=none,id=data,format=raw,cache=writeback,file={target}',
               '-device',('virtio-blk-pci' if bus=='pci' else 'virtio-blk-device')+',drive=data',
               '-drive',f'if=none,id=readonly,format=raw,readonly=on,file={negative}',
               '-device',('virtio-blk-pci' if bus=='pci' else 'virtio-blk-device')+',drive=readonly']
        print('HOST_BLOCK_MANIFEST',sha(initial[:4096]),sha(initial[4096:8192]),sha(rodata),flush=True)
        # Even the storage guest has a fresh host network namespace with no external route.
        ns=f'arm-storage-{os.getpid()}'
        run('ip','netns','add',ns); namespaces.append(ns)
        ip(ns,'link','set','lo','up')
        args=['ip','netns','exec',ns]+args
    elif kind=='flash':
        flash=Path(work.name)/'synthetic-nor.raw'
        flash_seed=bytes(i%251 for i in range(4096))
        flash_initial=flash_seed+b'\xff'*(64*1024*1024-4096)
        flash.write_bytes(flash_initial)
        print('FLASH_HOST_MANIFEST',sha(flash_seed),sha(flash_initial),flush=True)
        args+=['-nic','none','-drive',f'if=pflash,unit=1,format=raw,cache=writeback,file={flash}']
        ns=f'arm-flash-{os.getpid()}'
        run('ip','netns','add',ns); namespaces.append(ns)
        ip(ns,'link','set','lo','up')
        args=['ip','netns','exec',ns]+args
    else:
        up=f'arm-up-{os.getpid()}'; ns=f'arm-net-{os.getpid()}'
        for n in (up,ns):
            run('ip','netns','add',n); namespaces.append(n)
            ip(n,'link','set','lo','up')
        ip(up,'link','add','rtr0','type','veth','peer','name','uplink0','netns',ns)
        ip(up,'addr','add','198.18.42.1/24','dev','rtr0')
        ip(up,'link','set','rtr0','up')
        ip(ns,'link','add','br0','type','bridge')
        ip(ns,'link','set','uplink0','master','br0')
        ip(ns,'link','set','uplink0','up')
        run('ip','netns','exec',ns,'ip','tuntap','add','dev','tap0','mode','tap')
        ip(ns,'link','set','tap0','master','br0')
        ip(ns,'link','set','tap0','up')
        ip(ns,'link','set','br0','up')
        args+=['-netdev','tap,id=labnet,ifname=tap0,script=no,downscript=no',
               '-device',('virtio-net-pci' if bus=='pci' else 'virtio-net-device')+',netdev=labnet,id=labnic,mac=52:54:00:12:34:57'+(',romfile=' if bus=='pci' else '')]
        args=['ip','netns','exec',ns]+args
    for n in namespaces:
        for family in ('-4','-6'):
            need(not output('ip','-n',n,family,'route','show','default').strip(),'HOLD_EXTERNAL_ROUTE')
    print('ISOLATED_NO_EXTERNAL_ROUTE',flush=True)
    qemu=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    children.append(qemu)
    deadline=time.monotonic()+120
    last_enter=0
    while b'root@OpenWrt' not in buf:
        need(time.monotonic()<deadline,'HOLD_SERIAL_BOOT')
        pump(.5)
        if b'activate this console' in buf and time.monotonic()-last_enter>3:
            send('\n'); last_enter=time.monotonic()
    print('\nARM_GUEST_CONSOLE_READY',flush=True)
    state=qmp('query-status')
    need(state.get('running') is True,'HOLD_QMP_NOT_RUNNING')
    print('QMP_RUNNING',json.dumps(state,sort_keys=True),flush=True)
    board=guest("uname -m; cat /etc/openwrt_release; cat /sys/class/tty/console/active; cat /proc/cpuinfo")
    need('armv7l' in board and '24.10.2' in board and 'ttyAMA0' in board,'HOLD_REFERENCE_IDENTITY')
    print('ARMV7_PL011_BOOT_PASS',flush=True)
    before=guest("cat /proc/interrupts; printf 'UPTIME '; cut -d' ' -f1 /proc/uptime")
    guest('sleep 2')
    after=guest("cat /proc/interrupts; printf 'UPTIME '; cut -d' ' -f1 /proc/uptime")
    a=irq(before,lambda x:'arch_timer' in x and 'GIC' in x)
    b=irq(after,lambda x:'arch_timer' in x and 'GIC' in x)
    dt=float(markvalue(after,'UPTIME'))-float(markvalue(before,'UPTIME'))
    need(b>a and dt>=1.8,'HOLD_TIMER_GIC')
    print('TIMER_GIC_PASS',a,b,round(dt,3),flush=True)

    if kind=='storage':
        inventory=guest("for dev in /sys/block/vd*; do [ -d \"$dev\" ] || continue; "
             "printf 'BLOCK %s %s %s %s\\n' \"${dev##*/}\" \"$(cat \"$dev/size\")\" "
             "\"$(cat \"$dev/ro\")\" \"$(readlink -f \"$dev/device\")\"; done")
        rows=re.findall(r'^BLOCK (vd[a-z]+) (\d+) ([01]) (\S+)\s*$',inventory,re.M)
        writable=[x for x in rows if x[1:3]==('16384','0')]
        read_only=[x for x in rows if x[1:3]==('8192','1')]
        need(len(writable)==len(read_only)==1,'HOLD_BLOCK_GEOMETRY')
        need(all('virtio' in x[3] and transport in x[3] for x in (writable[0],read_only[0])),'HOLD_VIRTIO_BLOCK_TRANSPORT')
        print('BLOCK_BUS',bus,writable[0][3],read_only[0][3],flush=True)
        w,r=writable[0][0],read_only[0][0]
        print('BLOCK_MODEL_PASS',w,r,flush=True)
        prior=guest('cat /proc/interrupts')
        def blocksha(dev, index):
            s=guest(f"dd if=/dev/{dev} bs=4096 count=1 skip={index} 2>/dev/null | sha256sum")
            hits=re.findall(r'^([0-9a-f]{64})\s+-$',s,re.M)
            need(len(hits)==1,'HOLD_BLOCK_HASH')
            return hits[0]
        need(blocksha(w,0)==sha(initial[:4096]),'HOLD_BLOCK_INITIAL')
        need(blocksha(w,1)==sha(initial[4096:8192]),'HOLD_BLOCK_BEFORE_WRITE')
        need(blocksha(r,0)==sha(rodata[:4096]),'HOLD_BLOCK_READONLY_INITIAL')
        print('BLOCK_INITIAL_DATA_PASS',flush=True)
        guest(f"dd if=/dev/zero of=/dev/{w} bs=4096 seek=1 count=1 conv=notrunc && sync")
        need(blocksha(w,1)==sha(bytes(4096)),'HOLD_BLOCK_READBACK')
        need(blocksha(w,0)==sha(initial[:4096]),'HOLD_BLOCK_NEIGHBOR')
        print('BLOCK_GUEST_WRITE_PASS',flush=True)
        refusal=guest(f"dd if=/dev/zero of=/dev/{r} bs=512 count=1; rc=$?; echo RO_WRITE_EXIT $rc; true")
        need(int(markvalue(refusal,'RO_WRITE_EXIT'))!=0,'HOLD_READONLY_ACCEPTED_WRITE')
        need(blocksha(r,0)==sha(rodata[:4096]),'HOLD_READONLY_CHANGED')
        print('BLOCK_READONLY_DENY_PASS',flush=True)
        later=guest('cat /proc/interrupts')
        ia=irq(prior,lambda x:'virtio' in x)
        ib=irq(later,lambda x:'virtio' in x)
        need(ib>ia,'HOLD_BLOCK_IRQ_NO_DELTA')
        print('BLOCK_IRQ_PASS',ia,ib,flush=True)
        guest('sync')
        qmp('quit')
        qemu.wait(timeout=10)
        expected=initial[:4096]+bytes(4096)+initial[8192:]
        need(target.read_bytes()==expected and negative.read_bytes()==rodata,'HOLD_HOST_BACKING_DISAGREEMENT')
        print('BLOCK_HOST_BACKING_PASS',sha(expected),sha(rodata),flush=True)
    elif kind=='flash':
        block=qmp('query-block')
        entries=[x for x in block if x.get('inserted',{}).get('file')==str(flash) or x.get('inserted',{}).get('image',{}).get('filename')==str(flash)]
        print('FLASH_HOST_BACKEND_COUNT',len(entries),flush=True)
        if entries:
            x=entries[0]['inserted']
            print('FLASH_BACKEND',x.get('drv'),x.get('image',{}).get('virtual-size'),x.get('ro'),flush=True)
        guest("for node in /proc/device-tree/flash*; do [ -r \"$node/compatible\" ] || continue; printf 'FLASH_DT_COMPAT '; tr '\\000' ';' < \"$node/compatible\"; echo; done; ls /sys/bus/platform/drivers; ls /lib/modules/$(uname -r) | grep -E 'mtd|physmap|cfi' || true")
        result=guest("cat /proc/mtd; for dev in /sys/class/mtd/mtd[0-9]*; do "
            "[ -r \"$dev/type\" ] || continue; "
            "printf 'MTD %s %s %s %s\\n' \"${dev##*/}\" \"$(cat \"$dev/type\")\" "
            "\"$(cat \"$dev/size\")\" \"$(cat \"$dev/erasesize\")\"; done")
        candidates=re.findall(r'^MTD (mtd\d+) nor 67108864 (\d+)\s*$',result,re.M)
        need(len(candidates)>=1,'HOLD_NOR_GEOMETRY')
        def read_flash(dev):
            s=guest(f"dd if=/dev/{dev} bs=4096 count=1 2>/dev/null | sha256sum")
            hits=re.findall(r'^([0-9a-f]{64})\s+-$',s,re.M)
            need(len(hits)==1,'HOLD_NOR_READ')
            return hits[0]
        need(len(entries)==1 and entries[0]['inserted'].get('image',{}).get('virtual-size')==67108864,'HOLD_NOR_HOST_BACKEND_IDENTITY')
        matched=[(dev,int(erase)) for dev,erase in candidates if read_flash(dev)==sha(flash_seed)]
        need(len(matched)==1,'HOLD_NOR_BACKING_IDENTITY')
        dev,sector=matched[0]
        need(4096<=sector<=1024*1024 and 67108864%sector==0,'HOLD_NOR_ERASE_GEOMETRY')
        print('FLASH_MODEL_READ_PASS',dev,sector,sha(flash_seed),flush=True)
        # Exact unique synthetic backing witness above is mandatory before writes.
        guest(f"mtd erase /dev/{dev}",timeout=90)
        need(read_flash(dev)==sha(b'\xff'*4096),'HOLD_NOR_ERASE_READBACK')
        print('FLASH_ERASE_PASS',flush=True)
        guest(f"dd if=/dev/zero of=/tmp/arm-probe.bin bs=4096 count=1 && mtd write /tmp/arm-probe.bin /dev/{dev} && sync",timeout=90)
        need(read_flash(dev)==sha(bytes(4096)),'HOLD_NOR_PROGRAM_READBACK')
        print('FLASH_PROGRAM_PASS',flush=True)
        qmp('quit')
        qemu.wait(timeout=10)
        expected=bytes(4096)+b'\xff'*(64*1024*1024-4096)
        need(flash.read_bytes()==expected,'HOLD_NOR_HOST_BACKING_DISAGREEMENT')
        print('FLASH_HOST_BACKING_PASS',sha(expected),flush=True)
    else:
        nics=guest("for dev in /sys/class/net/eth*; do [ -d \"$dev\" ] || continue; "
             "printf 'NIC %s %s %s\\n' \"${dev##*/}\" \"$(cat \"$dev/address\")\" \"$(readlink -f \"$dev/device\")\"; done")
        n=re.findall(r'^NIC (eth\d+) 52:54:00:12:34:57 (\S+)\s*$',nics,re.M)
        need(len(n)==1 and 'virtio' in n[0][1] and transport in n[0][1],'HOLD_NIC_MODEL_TRANSPORT')
        print('NIC_BUS',bus,n[0][1],flush=True)
        iface=n[0][0]
        print('NIC_MODEL_PASS',iface,n[0][1],flush=True)
        # Wait for the stock image's late boot service activation before stopping
        # its policy manager. Tests use an isolated virtual NIC and static address.
        guest("sleep 40",timeout=55)
        guest("dmesg -n 1; /etc/init.d/network stop >/dev/null 2>&1 || true")
        deadline=time.monotonic()+30
        stable=0
        while stable<3:
            manager=guest("if pidof netifd >/dev/null || pidof udhcpc >/dev/null || pidof odhcp6c >/dev/null; then echo MANAGER_STATE running; else echo MANAGER_STATE stopped; fi; ip link show "+iface)
            stable=stable+1 if markvalue(manager,'MANAGER_STATE')=='stopped' else 0
            need(time.monotonic()<deadline,'HOLD_NETWORK_MANAGER_STILL_ACTIVE')
            time.sleep(1)
        print('MANAGER_STOPPED_PASS',flush=True)
        guest(f"ip link set {iface} down; ip link set {iface} nomaster 2>/dev/null || true; "
              f"ip addr flush dev {iface} scope global; ip link set {iface} up; "
              f"ip addr add 198.18.42.2/24 dev {iface}")
        def route_ready():
            sample=guest(f"ip -4 addr show dev {iface}; ip -4 route show; ip link show dev {iface}")
            need('198.18.42.2/24' in sample and '198.18.42.0/24' in sample and 'master br-lan' not in sample,'HOLD_STATIC_CONFIG_OR_ROUTE')
        route_ready()
        time.sleep(1)
        route_ready()
        print('NIC_CONFIG_READY_PASS',flush=True)
        def stats():
            s=guest(f"c=$(cat /sys/class/net/{iface}/carrier 2>/dev/null) || c=unavailable; "
                f"rx=$(cat /sys/class/net/{iface}/statistics/rx_packets); "
                f"tx=$(cat /sys/class/net/{iface}/statistics/tx_packets); "
                "printf 'CARRIER %s\\nRX %s\\nTX %s\\n' \"$c\" \"$rx\" \"$tx\"; cat /proc/interrupts")
            c=markvalue(s,'CARRIER')
            return ((-1 if c=='unavailable' else int(c)),int(markvalue(s,'RX')),int(markvalue(s,'TX')),irq(s,lambda x:'virtio' in x))
        def carrier(target):
            end=time.monotonic()+15
            while True:
                v=stats()
                if v[0]==target:return v
                need(time.monotonic()<end,'HOLD_CARRIER_TRANSITION')
                time.sleep(.5)
        def ping(expected):
            result=guest('ping -c 3 -W 2 198.18.42.1; rc=$?; echo PING_EXIT $rc; true',timeout=15)
            status=int(markvalue(result,'PING_EXIT'))
            if (status==0)!=expected:
                guest(f'ip -4 addr show dev {iface}; ip -4 route show; ip link show dev {iface}')
                raise RuntimeError('HOLD_PING_RESULT')
            if expected: need(re.search(r'3 packets transmitted, 3 (?:packets )?received',result),'HOLD_PING_PACKET_COUNT')
        prev=carrier(1)
        ping(True)
        following=stats()
        need(following[1]>prev[1] and following[2]>prev[2] and following[3]>prev[3],'HOLD_PACKET_OR_IRQ_DELTA')
        print('NIC_INITIAL_DATA_PASS',*prev,*following,flush=True)
        qmp('set_link',{'name':'labnic','up':False})
        carrier(0)
        ping(False)
        print('NIC_LINK_DOWN_DENY_PASS',flush=True)
        qmp('set_link',{'name':'labnic','up':True})
        prior=carrier(1)
        route_ready()
        print('NIC_STATIC_RETAINED',flush=True)
        ping(True)
        after=stats()
        need(after[1]>prior[1] and after[2]>prior[2] and after[3]>prior[3],'HOLD_RECOVERY_PACKET_OR_IRQ_DELTA')
        print('NIC_LINK_UP_RECOVERY_PASS',*prior,*after,flush=True)
        qmp('quit')
        qemu.wait(timeout=10)
    print('ARM_REFERENCE_FUNCTION_PASS',mode,flush=True)
finally:
    for child in reversed(children):
        if child.poll() is None:
            child.terminate()
            try: child.wait(timeout=5)
            except subprocess.TimeoutExpired: child.kill(); child.wait()
    for n in reversed(namespaces):
        subprocess.run(['ip','netns','del',n],check=False)
    work.cleanup()
