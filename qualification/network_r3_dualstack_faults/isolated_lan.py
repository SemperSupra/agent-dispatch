#!/usr/bin/env python3
"""Generic isolated Linux L2 fault-detection workcell; no target data or external links."""
import ipaddress, json, os, socket, struct, subprocess, sys, time

def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip()
def ns(n,*args): return run('ip','netns','exec',n,*args)
def ij(n,*args): return json.loads(ns(n,'ip','-j',*args))
def require(c, label):
    if not c: raise AssertionError(label)
    results.append(label)
def wait(f, timeout=5):
    t=time.monotonic()+timeout
    while time.monotonic()<t:
        v=f()
        if v: return v
        time.sleep(.1)
    return None

def setup():
    require(len(json.loads(run('ip','-j','link','show')))==1,'fresh namespace only loopback')
    run('ip','link','add','br0','type','bridge','mcast_snooping','0')
    run('ip','link','set','br0','up')
    for i,n in enumerate(('client','routera','routerb'),1):
        run('ip','netns','add',n)
        run('ip','link','add',f'v{i}','type','veth','peer','name','eth0','netns',n)
        run('ip','link','set',f'v{i}','master','br0')
        run('ip','link','set',f'v{i}','up')
        ns(n,'ip','link','set','lo','up')
        ns(n,'ip','link','set','eth0','address',f'02:00:00:00:00:0{i}')
        ns(n,'ip','link','set','eth0','up')
        ns(n,'ip','-6','addr','flush','dev','eth0','scope','link')
        ns(n,'ip','-6','addr','add',f'fe80::{i}/64','dev','eth0','nodad')
        ns(n,'ip','addr','add',f'192.0.2.{i}/24','dev','eth0')
    require(len(json.loads(run('ip','-j','link','show','master','br0')))==3,'three bridge ports only')

def ra_emit(source, prefix, lifetime, hops):
    s=socket.socket(socket.AF_INET6,socket.SOCK_RAW,socket.IPPROTO_ICMPV6)
    ix=socket.if_nametoindex('eth0')
    s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_IF,ix)
    s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_HOPS,int(hops))
    s.bind((source,0,0,ix))
    # ICMPv6 RA (kernel checksum); prefix option L+A flags, documentation-only ULA.
    msg=struct.pack('!BBHBBHII',134,0,0,64,0,int(lifetime),0,0)
    if prefix != '-':
        msg+=struct.pack('!BBBBIII16s',3,4,64,0xc0,120,60,0,ipaddress.IPv6Address(prefix).packed)
    s.sendto(msg,('ff02::1',0,0,ix)); s.close()

def routes(): return {r.get('gateway') for r in ij('client','-6','route','show','default')}
def ra():
    def emit(n,src,prefix,life,hops): ns(n,sys.executable,__file__,'emit-ra',src,prefix,str(life),str(hops))
    require(not routes(),'no default route before RA')
    emit('routera','fe80::2','fd00:1::',90,255)
    require(wait(lambda: routes()=={'fe80::2'}),'sole valid default router admitted by kernel')
    require(wait(lambda:any(a['local'].startswith('fd00:1:') for l in ij('client','-6','addr','show','dev','eth0') for a in l.get('addr_info',[]))),'kernel SLAAC address observed')
    emit('routerb','fe80::3','fd00:2::',90,64); time.sleep(.5)
    require(routes()=={'fe80::2'},'invalid hop-limit RA rejected by kernel')
    emit('routerb','fe80::3','fd00:2::',90,255)
    require(wait(lambda:routes()=={'fe80::2','fe80::3'}),'competing valid router observed')
    emit('routerb','fe80::3','-',0,255)
    require(wait(lambda:routes()=={'fe80::2'}),'zero router lifetime withdraws competing default route')
    require(any(a['local'].startswith('fd00:2:') for l in ij('client','-6','addr','show','dev','eth0') for a in l.get('addr_info',[])),'rogue prefix can persist after router withdrawal')

def bootp(op,xid,sid=None,mac=b'\x02\0\0\0\0\x01'):
    yi=socket.inet_aton('192.0.2.100') if op==2 else b'\0'*4
    p=struct.pack('!BBBBIHH4s4s4s4s16s64s128s',op,1,6,0,xid,0,0x8000,b'\0'*4,yi,b'\0'*4,b'\0'*4,mac.ljust(16,b'\0'),b'\0'*64,b'\0'*128)
    p+=b'\x63\x82\x53\x63'+bytes([53,1,2 if op==2 else 1])
    if sid: p+=bytes([54,4])+socket.inet_aton(sid)
    return p+b'\xff'

def parse_offer(p,xid):
    if len(p)<240 or p[0]!=2 or p[1:3]!=b'\x01\x06' or struct.unpack_from('!I',p,4)[0]!=xid or p[28:34]!=b'\x02\0\0\0\0\x01' or p[236:240]!=b'\x63\x82\x53\x63': return None
    opts={}; i=240; ended=False
    while i<len(p):
        k=p[i]; i+=1
        if k==255: ended=True; break
        if k==0: continue
        if i>=len(p): return None
        n=p[i]; i+=1
        if i+n>len(p) or k in opts: return None
        opts[k]=p[i:i+n]; i+=n
    if not ended or opts.get(53)!=b'\x02' or len(opts.get(54,b''))!=4: return None
    return socket.inet_ntoa(opts[54])
def udp(port):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1);s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'eth0\0');s.bind(('',port));return s

def dhcp_server(sid,wrong):
    s=udp(67);s.settimeout(4); print('ready',flush=True)
    p,_=s.recvfrom(2048); x=struct.unpack_from('!I',p,4)[0]; s.sendto(bootp(2,x+int(wrong),sid),('255.255.255.255',68));s.close()
def dhcp_client():
    s=udp(68); x=0x5a123456; s.sendto(bootp(1,x),('255.255.255.255',67)); s.settimeout(.75); accepted=[]; rejected=0
    try:
        while True:
            p,a=s.recvfrom(2048); v=parse_offer(p,x)
            if v: accepted.append(v)
            else: rejected+=1
    except TimeoutError: pass
    print(json.dumps({'accepted':sorted(accepted),'rejected':rejected}));s.close()
def dhcp():
    def cell(servers):
        ps=[]
        try:
            for n,sid,wrong in servers:
                p=subprocess.Popen(['ip','netns','exec',n,sys.executable,__file__,'dhcp-server',sid,str(wrong)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True);ps.append(p)
                if p.stdout.readline().strip()!='ready': raise RuntimeError('server not ready')
            v=json.loads(ns('client',sys.executable,__file__,'dhcp-client'))
            for p in ps:
                out,err=p.communicate(timeout=5)
                if p.returncode: raise RuntimeError(err)
            return v
        finally:
            for p in ps:
                if p.poll() is None: p.kill();p.wait()
    a=('routera','192.0.2.2',0); b=('routerb','192.0.2.3',0)
    require(cell([a])=={'accepted':['192.0.2.2'],'rejected':0},'one DHCP offer received on bridge')
    require(cell([a,b])=={'accepted':['192.0.2.2','192.0.2.3'],'rejected':0},'two distinct DHCP server offers detected')
    require(cell([a,('routerb','192.0.2.3',1)])=={'accepted':['192.0.2.2'],'rejected':1},'mismatched transaction offer rejected')
    require(parse_offer(bootp(2,1,'192.0.2.2')[:239],1) is None,'truncated offer rejected')
    require(parse_offer(bootp(2,1,'192.0.2.2',b'\xff'*6),1) is None,'foreign client offer rejected')
    require(parse_offer(bootp(2,1,'192.0.2.2')[:-1],1) is None,'missing end marker rejected')
    run('ip','link','set','v3','down')
    # No server process on isolated port: verify intended remaining path, then restore and rerun competition.
    require(cell([a])=={'accepted':['192.0.2.2'],'rejected':0},'single server reachable with other link down')
    run('ip','link','set','v3','up')
    require(cell([a,b])=={'accepted':['192.0.2.2','192.0.2.3'],'rejected':0},'dual offers observable after restoring link')

if __name__=='__main__':
    mode=sys.argv[1]
    if mode in ('emit-ra','dhcp-server','dhcp-client'):
        if not os.environ.get('OUTER_NETNS') or os.readlink('/proc/self/ns/net')==os.environ['OUTER_NETNS']:
            sys.exit('REFUSED: helper outside isolated network namespace')
        if not os.environ.get('OUTER_MNTNS') or os.readlink('/proc/self/ns/mnt')==os.environ['OUTER_MNTNS']:
            sys.exit('REFUSED: helper outside isolated mount namespace')
        if {x['ifname'] for x in json.loads(run('ip','-j','link','show'))}!={'lo','eth0'}:
            sys.exit('REFUSED: helper endpoint interfaces differ')
    if mode=='emit-ra': ra_emit(*sys.argv[2:]);sys.exit(0)
    if mode=='dhcp-server': dhcp_server(*sys.argv[2:]);sys.exit(0)
    if mode=='dhcp-client': dhcp_client();sys.exit(0)
    if mode not in ('ra','dhcp'): sys.exit('unknown batch')
    # The launcher must create a new net and mount namespace, and a private empty tmpfs.
    if not os.environ.get('OUTER_NETNS') or os.readlink('/proc/self/ns/net')==os.environ['OUTER_NETNS']:
        sys.exit('REFUSED: no distinct network namespace')
    if not os.environ.get('OUTER_MNTNS') or os.readlink('/proc/self/ns/mnt')==os.environ['OUTER_MNTNS']:
        sys.exit('REFUSED: no distinct mount namespace')
    if run('findmnt','-n','-o','FSTYPE','--mountpoint','/run/netns')!='tmpfs' or os.listdir('/run/netns'):
        sys.exit('REFUSED: namespace registry not empty private tmpfs')
    if [x['ifname'] for x in json.loads(run('ip','-j','link','show'))]!=['lo']:
        sys.exit('REFUSED: non-loopback interface present')
    results=[]
    try:
        setup(); {'ra':ra,'dhcp':dhcp}[mode]()
        print(json.dumps({'batch':mode,'status':'pass','kernel':os.uname().release,'checks':results,'count':len(results)},sort_keys=True))
    finally:
        for n in ('client','routera','routerb'):
            try: run('ip','netns','del',n)
            except subprocess.CalledProcessError: pass
