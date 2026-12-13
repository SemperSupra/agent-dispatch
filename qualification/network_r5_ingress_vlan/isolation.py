#!/usr/bin/env python3
"""Synthetic, isolated Linux bridge: active DHCP offer ingress and VLAN scope."""
import json, os, socket, struct, subprocess, sys, time

def run(*a): return subprocess.check_output(a, text=True, stderr=subprocess.STDOUT).strip()
def js(*a): return json.loads(run(*a))
def ns(n,*a): return run('ip','netns','exec',n,*a)
def check(v,label):
    if not v: raise AssertionError(label)
    checks.append(label)
def guard(mode):
    for key,kind in [('OUTER_NETNS','net'),('OUTER_MNTNS','mnt')]:
        if not os.environ.get(key) or os.readlink('/proc/self/ns/'+kind)==os.environ[key]:
            sys.exit('REFUSED: missing distinct '+kind+' namespace')
    if run('findmnt','-n','-o','FSTYPE','--mountpoint','/run/netns')!='tmpfs':
        sys.exit('REFUSED: missing private registry')
    links={x['ifname'] for x in js('ip','-j','link','show')}
    expected={'lo'} if mode=='main' else {'lo','eth0'} if mode=='endpoint' else {'lo','br0','v1','v2','v3','v4'}
    if links!=expected or (mode=='main' and os.listdir('/run/netns')):
        sys.exit('REFUSED: unexpected interfaces or registry')

def setup(vlan):
    run('ip','link','add','br0','type','bridge','mcast_snooping','0')
    if vlan: run('ip','link','set','br0','type','bridge','vlan_filtering','1','vlan_default_pvid','0')
    run('ip','link','set','br0','up')
    for i,n in enumerate(('client','good','other','peer'),1):
        run('ip','netns','add',n)
        run('ip','link','add',f'v{i}','type','veth','peer','name','eth0','netns',n)
        run('ip','link','set',f'v{i}','master','br0')
        run('ip','link','set',f'v{i}','up')
        ns(n,'ip','link','set','lo','up')
        ns(n,'ip','link','set','eth0','address',f'02:00:00:00:00:0{i}')
        ns(n,'ip','link','set','eth0','up')
        if vlan: run('bridge','vlan','add','dev',f'v{i}','vid',str(100 if i<=2 else 200),'pvid','untagged')
    time.sleep(.5)
    check(len(js('ip','-j','link','show','master','br0'))==4,'four isolated ports')
    check(all(p.get('state')=='forwarding' for p in js('bridge','-j','link','show')),'ports initially forwarding')

def capture(n,iface,tag):
    args=[sys.executable,__file__,'capture',iface,tag]
    return subprocess.Popen((['ip','netns','exec',n] if n else [])+args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
def capture_main(iface,tag):
    guard('endpoint' if iface=='eth0' else 'bridge')
    if iface not in ('eth0','v1','v2','v3','v4'):sys.exit('REFUSED: unsupported interface')
    s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3));s.bind((iface,3));s.settimeout(.1)
    print('ready',flush=True);seen=[];end=time.monotonic()+4.0
    marker=tag.encode()
    while time.monotonic()<end:
        try:p,a=s.recvfrom(2048)
        except TimeoutError:continue
        if len(p)>=14 and marker in p[14:] and a[2]!=4:
            seen.append(p[6:12].hex()+':'+p[12:14].hex())
    print(json.dumps(sorted(seen)));s.close()

def checksum(p):
    if len(p)%2:p+=b'\0'
    total=sum(struct.unpack('!'+str(len(p)//2)+'H',p))
    while total>>16:total=(total&65535)+(total>>16)
    return (~total)&65535

def send_main(kind,tag):
    guard('endpoint')
    if kind not in ('offer','1905','broadcast'):sys.exit('REFUSED: unsupported frame')
    s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3));s.bind(('eth0',3));mac=s.getsockname()[4];num=mac[-1]
    if kind=='offer':
        ip=socket.inet_aton('192.0.2.'+str(num));dest=b'\xff'*4
        # BOOTP/DHCPOFFER with synthetic client ID, server ID and diagnostic marker.
        body=struct.pack('!BBBBIHH4s4s4s4s16s64s128s',2,1,6,0,0x514f0102,0,0x8000,b'\0'*4,socket.inet_aton('192.0.2.100'),ip,b'\0'*4,b'\x02\0\0\0\0\x01'.ljust(16,b'\0'),b'\0'*64,b'\0'*128)
        body+=b'\x63\x82\x53\x63'+bytes([53,1,2,54,4])+ip+bytes([224,len(tag)])+tag.encode()+b'\xff'
        udp=struct.pack('!HHHH',67,68,8+len(body),0)+body
        header=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),0,0,64,17,0,ip,dest)
        header=header[:10]+struct.pack('!H',checksum(header))+header[12:]
        etype=0x0800;dst=b'\xff'*6;payload=header+udp
    else:
        etype=0x893a if kind=='1905' else 0x88b5
        dst=bytes.fromhex('0180c2000013') if kind=='1905' else b'\xff'*6
        payload=tag.encode().ljust(46,b'\0')
    frame=dst+mac+struct.pack('!H',etype)+payload
    if s.sendto(frame,('eth0',etype))!=len(frame):raise RuntimeError('short send')
    s.close()

def cell(tag,kind,senders,witnesses,expected):
    ps=[capture(n,iface,tag) for n,iface in witnesses]
    try:
        for p in ps:
            if p.stdout.readline().strip()!='ready':raise RuntimeError('capture not ready')
        sendps=[subprocess.Popen(['ip','netns','exec',n,sys.executable,__file__,'send',kind,tag],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for n in senders]
        for p in sendps:
            out,err=p.communicate(timeout=8)
            if p.returncode:raise RuntimeError(err)
        observed=[]
        for p in ps:
            out,err=p.communicate(timeout=8)
            if p.returncode:raise RuntimeError(err)
            observed.append(json.loads(out))
        if observed!=expected: raise AssertionError((tag,observed,expected))
        check(True,tag+' exact ingress and receiver witnesses')
    finally:
        for p in ps:
            if p.poll() is None:p.kill();p.wait()

def dhcp():
    g='020000000002:0800';b='020000000003:0800';w=[(None,'v2'),(None,'v3'),('client','eth0')]
    cell('offer-baseline','offer',['good','other'],w,[[g],[b],[g,b]])
    run('bridge','link','set','dev','v3','state','0')
    check(js('bridge','-j','link','show','dev','v3')[0]['state']=='disabled','competing port disabled')
    cell('offer-blocked','offer',['good','other'],w,[[g],[b],[g]])
    run('ip','link','set','v3','down');run('ip','link','set','v3','up')
    time.sleep(.3)
    check(js('bridge','-j','link','show','dev','v3')[0]['state']=='forwarding','competing port restored')
    cell('offer-restored','offer',['good','other'],w,[[g],[b],[g,b]])

def vlan():
    b='020000000003:893a';w=[(None,'v3'),('client','eth0'),('peer','eth0')]
    cell('scope-baseline','1905',['other'],w,[[b],[],[b]])
    # Temporarily move one access port to VLAN 100, then restore exactly.
    run('bridge','vlan','del','dev','v3','vid','200')
    run('bridge','vlan','add','dev','v3','vid','100','pvid','untagged')
    cell('scope-moved','1905',['other'],w,[[b],[b],[]])
    run('bridge','vlan','del','dev','v3','vid','100')
    run('bridge','vlan','add','dev','v3','vid','200','pvid','untagged')
    cell('scope-restored','1905',['other'],w,[[b],[],[b]])
    g='020000000002:88b5'
    cell('scope-broadcast','broadcast',['good'],[(None,'v2'),('client','eth0'),('peer','eth0')],[[g],[g],[]])

if __name__=='__main__':
    mode=sys.argv[1]
    if mode=='capture':capture_main(*sys.argv[2:]);sys.exit(0)
    if mode=='send':send_main(*sys.argv[2:]);sys.exit(0)
    if mode not in ('dhcp','vlan'):sys.exit('unknown batch')
    guard('main');checks=[]
    try:
        setup(mode=='vlan');{'dhcp':dhcp,'vlan':vlan}[mode]()
        print(json.dumps({'batch':mode,'kernel':os.uname().release,'checks':checks,'count':len(checks),'status':'pass'},sort_keys=True))
    finally:
        for n in ('client','good','other','peer'):
            try:run('ip','netns','del',n)
            except subprocess.CalledProcessError:pass
