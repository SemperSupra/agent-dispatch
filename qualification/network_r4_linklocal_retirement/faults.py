#!/usr/bin/env python3
"""Disposable synthetic bridge cells; no external interfaces or real devices."""
import ipaddress,json,os,socket,struct,subprocess,sys,time

def run(*a): return subprocess.check_output(a,text=True,stderr=subprocess.STDOUT).strip()
def ns(n,*a): return run('ip','netns','exec',n,*a)
def js(*a): return json.loads(run(*a))
def nj(n,*a): return json.loads(ns(n,*a))
def check(x,name):
    if not x: raise AssertionError(name)
    checks.append(name)
def wait(f,timeout=6):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        v=f()
        if v:return v
        time.sleep(.1)
    return None

def guard(helper=False):
    for key,kind in [('OUTER_NETNS','net'),('OUTER_MNTNS','mnt')]:
        if not os.environ.get(key) or os.readlink('/proc/self/ns/'+kind)==os.environ[key]:sys.exit('REFUSED: missing isolated '+kind)
    links={x['ifname'] for x in js('ip','-j','link','show')}
    if links!=({'lo','eth0'} if helper else {'lo'}):sys.exit('REFUSED: unexpected interfaces')
    if run('findmnt','-n','-o','FSTYPE','--mountpoint','/run/netns')!='tmpfs':sys.exit('REFUSED: missing private registry')
    if not helper and os.listdir('/run/netns'):sys.exit('REFUSED: registry not empty')

def setup():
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
    check(len(js('ip','-j','link','show','master','br0'))==3,'three isolated ports')
    check(wait(lambda:len([p for p in js('bridge','-j','link','show') if p.get('state')=='forwarding'])==3),'all ports forwarding before treatment')
    time.sleep(.5)

def helper(n,*args): return ns(n,sys.executable,__file__,*map(str,args))
def capture(n,mode,*args):
    return subprocess.Popen(['ip','netns','exec',n,sys.executable,__file__,mode,*map(str,args)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
def ready(p):
    if p.stdout.readline().strip()!='ready':raise RuntimeError('receiver not ready')
def finish(p):
    out,err=p.communicate(timeout=5)
    if p.returncode:raise RuntimeError(err)
    return json.loads(out)

def frame_send(dst,etype,tag):
    s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3));s.bind(('eth0',3))
    frame=bytes.fromhex(dst)+s.getsockname()[4]+int(etype,16).to_bytes(2,'big')+tag.encode().ljust(46,b'\0')
    print(s.sendto(frame,('eth0',int(etype,16))));s.close()
def frame_recv(tag):
    s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3));s.bind(('eth0',3));s.settimeout(.1)
    print('ready',flush=True);seen=[];end=time.monotonic()+2.5
    while time.monotonic()<end:
        try:p,a=s.recvfrom(2048)
        except TimeoutError:continue
        if p[14:]==tag.encode().ljust(46,b'\0') and a[2]!=4:seen.append(p[:6].hex()+':'+p[12:14].hex())
    print(json.dumps(seen));s.close()
def l2():
    def cell(dst,etype,tag,expected):
        p=capture('client','frame-recv',tag)
        try:
            ready(p);time.sleep(.15);check(helper('routerb','frame-send',dst,etype,tag)=='60',tag+' sender accepted 60 bytes')
            observed=finish(p);check(observed==expected,tag+' receiver exact expected frames '+str(observed))
        finally:
            if p.poll() is None:p.kill();p.wait()
    cell('ffffffffffff','88b5','broadcast',['ffffffffffff:88b5'])
    cell('0180c2000013','893a','1905-header',['0180c2000013:893a'])
    cell('0180c200000e','88cc','lldp-header',[])
    run('ip','link','set','br0','type','bridge','group_fwd_mask','16384')
    cell('0180c200000e','88cc','lldp-enabled',['0180c200000e:88cc'])
    run('ip','link','set','br0','type','bridge','group_fwd_mask','0')
    cell('0180c200000e','88cc','lldp-restored',[])
    run('bridge','link','set','dev','v3','state','0')
    cell('0180c2000013','893a','1905-blocked',[])
    run('bridge','link','set','dev','v3','state','3')
    run('ip','link','set','v3','down');run('ip','link','set','v3','up')
    check(wait(lambda:js('bridge','-j','link','show','dev','v3')[0]['state']=='forwarding'),'bridge port forwarding restored')
    cell('0180c2000013','893a','1905-restored',['0180c2000013:893a'])

def emit_ra(src,prefix,router,valid,preferred):
    s=socket.socket(socket.AF_INET6,socket.SOCK_RAW,socket.IPPROTO_ICMPV6);ix=socket.if_nametoindex('eth0')
    s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_IF,ix);s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_MULTICAST_HOPS,255);s.bind((src,0,0,ix))
    p=struct.pack('!BBHBBHII',134,0,0,64,0,int(router),0,0)+struct.pack('!BBBBIII16s',3,4,64,0xc0,int(valid),int(preferred),0,ipaddress.IPv6Address(prefix).packed)
    s.sendto(p,('ff02::1',0,0,ix));s.close()
def addrs(prefix):
    return [a for l in nj('client','ip','-j','-6','addr','show','dev','eth0') for a in l.get('addr_info',[]) if a['local'].startswith(prefix)]
def routes():return {r.get('gateway') for r in nj('client','ip','-j','-6','route','show','default')}
def ra():
    helper('routera','emit-ra','fe80::2','fd00:1::',90,90,90)
    check(wait(lambda:routes()=={'fe80::2'} and addrs('fd00:1:')),'intended router and address present')
    helper('routerb','emit-ra','fe80::3','fd00:2::',30,12,10)
    check(wait(lambda:routes()=={'fe80::2','fe80::3'} and addrs('fd00:2:')),'second router and address present')
    helper('routerb','emit-ra','fe80::3','fd00:2::',0,0,0)
    check(wait(lambda:routes()=={'fe80::2'}),'second default withdrawn')
    check(wait(lambda:bool(addrs('fd00:2:')) and all(a['preferred_life_time']==0 for a in addrs('fd00:2:'))),'second address deprecated but retained after zero PIO')
    check(all(0<a['valid_life_time']<=12 for a in addrs('fd00:2:')),'remaining valid lifetime positive and bounded')
    check(wait(lambda:not addrs('fd00:2:'),18),'second address expires naturally')
    check(routes()=={'fe80::2'} and bool(addrs('fd00:1:')),'intended state retained after expiry')

if __name__=='__main__':
    mode=sys.argv[1]
    if mode in ('frame-send','frame-recv','emit-ra'):
        guard(True);{'frame-send':frame_send,'frame-recv':frame_recv,'emit-ra':emit_ra}[mode](*sys.argv[2:]);sys.exit(0)
    if mode not in ('ra','l2'):sys.exit('unknown batch')
    guard();checks=[]
    try:
        setup();{'ra':ra,'l2':l2}[mode]();print(json.dumps({'batch':mode,'kernel':os.uname().release,'checks':checks,'count':len(checks),'status':'pass'},sort_keys=True))
    finally:
        for n in ('client','routera','routerb'):
            try:run('ip','netns','del',n)
            except subprocess.CalledProcessError:pass
