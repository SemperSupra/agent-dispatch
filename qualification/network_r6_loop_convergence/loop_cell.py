#!/usr/bin/env python3
"""Synthetic two-bridge failover; no external interfaces, never close a live cycle."""
import json, os, subprocess as sp, sys, time

def run(*args):
    return sp.check_output(args, text=True, stderr=sp.STDOUT).strip()
def js(*args): return json.loads(run(*args))
def guard():
    for key,kind in [('OUTER_NETNS','net'),('OUTER_MNTNS','mnt')]:
        if not os.environ.get(key) or os.readlink('/proc/self/ns/'+kind)==os.environ[key]:
            sys.exit('REFUSED: missing distinct '+kind+' namespace')
    if {r['ifname'] for r in js('ip','-j','link','show')}!={'lo'}:
        sys.exit('REFUSED: non-loopback interface')
    if run('findmnt','-n','-o','FSTYPE','--mountpoint','/run/netns')!='tmpfs' or os.listdir('/run/netns'):
        sys.exit('REFUSED: missing empty private namespace registry')

def check(ok,label):
    if not ok: raise AssertionError(label)
    checks.append(label)

def up(name): return 'UP' in js('ip','-j','link','show','dev',name)[0]['flags']
EDGES={'primary':('p1','p2'),'standby':('s1','s2')}
def active():
    # Both ends must be administratively up; asymmetric state is not admitted.
    result=set()
    for key,(a,b) in EDGES.items():
        av,bv=up(a),up(b)
        if av!=bv: raise RuntimeError('asymmetric link: '+key)
        if av: result.add(key)
    return result

def transition(target,on):
    if target not in EDGES or type(on) is not bool: return 'DENIED'
    current=active()
    desired=current|{target} if on else current-{target}
    if len(desired)>1: return 'DENIED_CYCLE'
    if current==desired:return 'NOOP'
    for name in EDGES[target]:run('ip','link','set',name,'up' if on else 'down')
    if active()!=desired:raise RuntimeError('readback mismatch')
    return 'APPLIED'

def ping(expect):
    # Isolated documentation network, only a two-endpoint test path.
    p=sp.run(['ip','netns','exec','client','ping','-n','-c','1','-W','1','192.0.2.2'],stdout=sp.PIPE,stderr=sp.STDOUT,text=True,timeout=4)
    return (p.returncode==0) == expect

def wait_ping():
    for _ in range(5):
        if ping(True):return True
        time.sleep(.2)
    return False

def setup():
    for b in ('br1','br2'):
        run('ip','link','add',b,'type','bridge','stp_state','0','mcast_snooping','0')
        run('ip','link','set',b,'up')
    for key,(a,b) in EDGES.items():
        run('ip','link','add',a,'type','veth','peer','name',b)
        run('ip','link','set',a,'master','br1');run('ip','link','set',b,'master','br2')
    for i,n in enumerate(('client','server'),1):
        run('ip','netns','add',n)
        run('ip','link','add',f'h{i}','type','veth','peer','name','eth0','netns',n)
        run('ip','link','set',f'h{i}','master',f'br{i}')
        run('ip','link','set',f'h{i}','up')
        for args in [('link','set','lo','up'),('link','set','eth0','up'),('addr','add',f'192.0.2.{i}/24','dev','eth0')]:
            run('ip','netns','exec',n,'ip',*args)
    check(active()==set(),'both interbridge links initially down')
    check(all(len(js('ip','-j','link','show','master',b))==3 for b in ('br1','br2')),'two bridges and three ports each')

def experiment():
    check(transition('primary',True)=='APPLIED' and active()=={'primary'},'initial primary admitted')
    check(wait_ping(),'primary path reachable')
    check(transition('standby',True)=='DENIED_CYCLE' and active()=={'primary'},'make-before-break cycle refused without effect')
    check(wait_ping(),'denial preserves connectivity')
    check(transition('primary',True)=='NOOP' and active()=={'primary'},'repeat primary is no-op')
    check(transition('primary',False)=='APPLIED' and active()==set(),'primary removed before standby')
    check(ping(False),'disconnected control unreachable')
    check(transition('standby',True)=='APPLIED' and active()=={'standby'},'standby admitted after break')
    check(wait_ping(),'standby path reachable')
    check(transition('primary',True)=='DENIED_CYCLE' and active()=={'standby'},'reverse cycle refused without effect')
    check(transition('standby',False)=='APPLIED' and active()==set(),'standby removed before rollback')
    check(transition('primary',True)=='APPLIED' and active()=={'primary'},'original primary restored')
    check(wait_ping(),'rollback connectivity verified')
    check(transition('unknown',True)=='DENIED' and active()=={'primary'},'unknown link denied without effect')

if __name__=='__main__':
    guard();checks=[]
    try:
        setup();experiment()
        print(json.dumps({'batch':'loop','status':'pass','kernel':os.uname().release,'count':len(checks),'checks':checks},sort_keys=True))
    finally:
        for n in ('client','server'):
            try:run('ip','netns','del',n)
            except sp.CalledProcessError:pass
