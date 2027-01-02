#!/usr/bin/env python3
"""Bounded observer-factorial adapter for an existing isolated runtime harness.

No new guest state, service, network, privileges or raw trace publication.
"""
import collections, hashlib, json, pathlib, random, shutil, sys, time

PIN='6570b44b2b1fffeba6377e9783fe06d0fc88582c'
HOSTS=('NONE','LEGACY','LINEAGE')
LEVELS=tuple(h+'_'+g for h in HOSTS for g in ('OFF','ON'))
TIMES=(.25,1.,3.,6.5,7.5,8.)
EXTRA='clone,clone3,fork,vfork,execveat'

def gitblob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()

def factors(level):
    if level not in LEVELS:raise ValueError('observer level')
    h,g=level.split('_');return h,g=='ON'

def schedule(target):
    levels=[(x,True) for x in LEVELS]+[('NONE_OFF',False),('LINEAGE_ON',False)]
    random.Random(109+int(target)).shuffle(levels)
    return [dict(block=b,observer=x,shmPresent=p,runtime='PRESENT_RW',tmpPresent=True,
                 providerPresent=False,loggingPresent=True)
            for b,order in ((1,levels),(2,list(reversed(levels)))) for x,p in order]

def command(cmd,level):
    h,g=factors(level);c=list(cmd)
    if c.count('--')!=1 or c.count('-strace')!=1 or c[0]!='strace':raise ValueError('command shape')
    if h=='NONE':c=c[c.index('--')+1:]
    elif h=='LINEAGE':
        indices=[i for i,x in enumerate(c) if x.startswith('trace=')]
        if len(indices)!=1:raise ValueError('trace selector')
        i=indices[0];c[i]+=','+EXTRA
    if not g:c.remove('-strace')
    if (c[0]=='strace')!=(h!='NONE') or ('-strace' in c)!=g:raise ValueError('observer command')
    return c

def late_status(samples,times):
    if len(samples)!=3 or len(times)!=3 or any(type(t) is not int for t in times):return 'UNCERTAIN'
    if not all(lo<=t<=lo+1000 for lo,t in zip((6500,7500,8000),times)) or not times[0]<times[1]<times[2]:return 'UNCERTAIN'
    if any(x[2].get('foreignQemuArgv')!=0 or x[2].get('unreadableProcEntries')!=0 for x in samples):return 'UNCERTAIN'
    stable=set.intersection(*(set(x[0]) for x in samples))
    if stable:return 'STABLE_LATE_TARGET'
    if all(not x[0] for x in samples):return 'NO_LATE_TARGET_OBSERVED'
    return 'UNCERTAIN'

def observe(proc,root,qemu,guest,sink):
    from kernel_witness import namespace_children,snapshot,repeat_facts,retire
    start=time.monotonic();samples=[];ms=[];first_exit=None;w=None
    def poll():
        nonlocal first_exit
        r=proc.poll()
        if r is not None and first_exit is None:first_exit=round((time.monotonic()-start)*1000)
        return r
    try:
        if poll() is None and proc.pid not in namespace_children() and poll() is None:raise ValueError('launcher scope')
        for until in TIMES:
            while time.monotonic()-start<until:
                sink.drain();poll();time.sleep(.025)
            sink.drain();poll()
            samples.append(snapshot(root,qemu,guest,set()))
            ms.append(round((time.monotonic()-start)*1000))
        before=poll();w=repeat_facts(samples[-3:]);w['sampleMilliseconds']=ms[-3:]
        w['lateStatus']=late_status(samples[-3:],ms[-3:])
        w['earlySamples']=[{'milliseconds':t,**x[2]} for t,x in zip(ms[:3],samples[:3])]
        w['launcherExitBeforeRetirement']=before;w['firstObservedLauncherExitMs']=first_exit
        w['stableTargetLivenessAdmitted']=w['lateStatus']=='STABLE_LATE_TARGET'
        return before is None,{'kernelLivenessWitness':w,'observationWindowSeconds':8}
    finally:
        r=retire(proc)
        if w is not None:
            w['allNamespaceChildrenRetired']=r['allNamespaceChildrenRetired'];w['launcherReaped']=r['launcherReaped']

def trace_receipt(level,cmd,raw,host,trace_present,qemu):
    from ipc_witness import host_connects
    from provider_diagnostics import GUEST
    h,g=factors(level)
    if (cmd[0]=='strace')!=(h!='NONE') or ('-strace' in cmd)!=g:raise ValueError('actual observer configuration')
    if trace_present!=(h!='NONE'):raise ValueError('host trace file presence')
    scope=host_connects(host,qemu)[2] if trace_present else None
    n=sum(bool(GUEST.match(x)) for x in raw.splitlines()) if g else None
    if (scope is not None and not scope['targetExecObserved']) or (g and not n):raise ValueError('requested observer absent')
    result={'level':level,'hostMode':h,'guestTrace':g,'hostTracePresent':trace_present,
            'hostTargetExecObserved':scope['targetExecObserved'] if scope is not None else None,
            'guestSyscallLines':n,'launcherRole':'HOST_TRACER' if h!='NONE' else 'QEMU_LAUNCHER'}
    if h=='LINEAGE':
        from lineage_witness import lineage_facts
        result['boundedLineage']=lineage_facts(host,qemu,set(),set())
    return result

def evaluate(rows,target):
    plan=schedule(target);cells=[]
    if len(rows)!=len(plan):raise ValueError('design cardinality')
    for r,p in zip(rows,plan):
        if any(type(r.get(k)) is not type(v) or r[k]!=v for k,v in p.items()):raise ValueError('design order')
        o=r['observation'];c=o['consumer'];w=c['kernelLivenessWitness'];t=o['shmTreatment'];d=o['capture'];v=c['observerReceipt'];h,g=factors(p['observer'])
        if (r['namespaceExitCode']!=0 or o['status']!='OBSERVED_SHM_DOE' or t['present'] is not p['shmPresent']
            or t['sameUidProbe']!=('MAPPED_WRITE_READBACK' if p['shmPresent'] else 'ENOENT') or t['initiallyEmpty'] is not True or t['noFabricatedState'] is not True
            or o['sameUidConnectProbe']!='SUCCESS' or o['socketRetired'] is not True or o['namespaceRetired'] is not True
            or c['launcherReaped'] is not True or c['traceAtByteLimit'] is not False or w['allNamespaceChildrenRetired'] is not True or w['launcherReaped'] is not True
            or d['receiveBudgetReached'] is not False or d['truncatedDatagrams']!=0 or d['replySent'] is not False or d['payloadPersisted'] is not False
            or v['level']!=p['observer'] or v['hostMode']!=h or v['guestTrace'] is not g or v['hostTracePresent'] is not (h!='NONE')
            or v['hostTargetExecObserved'] is not (True if h!='NONE' else None) or (g and not v['guestSyscallLines']) or (not g and v['guestSyscallLines'] is not None)):
            raise ValueError('incomplete control or observer treatment')
        if len(w['samples'])!=3 or len(w['sampleMilliseconds'])!=3 or len(w['earlySamples'])!=3:raise ValueError('missing passive witness')
        if w['lateStatus'] not in ('STABLE_LATE_TARGET','NO_LATE_TARGET_OBSERVED','UNCERTAIN'):raise ValueError('late class')
        if w['stableTargetLivenessAdmitted'] is not (w['lateStatus']=='STABLE_LATE_TARGET'):raise ValueError('late consistency')
        times=w['sampleMilliseconds'];counts=[x['exactProviderProcesses'] for x in w['samples']]
        clean=all(type(t) is int and lo<=t<=lo+1000 for lo,t in zip((6500,7500,8000),times)) and times[0]<times[1]<times[2]
        clean=clean and all(x['foreignQemuArgv']==x['unreadableProcEntries']==0 for x in w['samples'])
        stable=w['stableProviderIncarnations']
        if type(stable) is not int or any(type(n) is not int or n<0 for n in counts) or not 0<=stable<=min(counts):raise ValueError('invalid incarnation count')
        expected='STABLE_LATE_TARGET' if clean and stable else 'NO_LATE_TARGET_OBSERVED' if clean and not any(counts) else 'UNCERTAIN'
        if w['lateStatus']!=expected:raise ValueError('late summary mismatch')
        cells.append(dict(block=p['block'],observer=p['observer'],shmPresent=p['shmPresent'],lateStatus=w['lateStatus'],
                     stableProviderIncarnations=w['stableProviderIncarnations'],stableSocketOwnershipPairs=w['stableSocketOwnershipPairs'],
                     launcherRole=v['launcherRole'],launcherExitBeforeRetirement=w['launcherExitBeforeRetirement'],
                     finalLauncherExit=c['exitCode'],receivedDatagrams=d['receivedDatagrams']))
    return {'cells':cells,'claim':'BOUNDED_OBSERVER_FACTORIAL','serviceReadyVerified':False,'nativeMeshVerified':False,'observerNeutralityVerified':False}

def augment(path):
    path=pathlib.Path(path);before=path.read_bytes()
    if gitblob(before)!=PIN:raise ValueError('provider source pin mismatch')
    s=before.decode('utf-8')
    def once(old,new):
        nonlocal s
        if s.count(old)!=1:raise ValueError('source context')
        s=s.replace(old,new)
    once('import shm_doe as shmdoe','import shm_doe as shmdoe\nimport observer_doe as obsdoe')
    once('logging_sink=None):\n    out=scratch/', 'logging_sink=None,observer=None):\n    out=scratch/')
    once('    def limits():\n', '    if label=="shm-liveness":cmd=obsdoe.command(cmd,observer)\n    def limits():\n')
    once('shmdoe.observe_liveness(proc,root,QEMU_PATH,argv[0],logging_sink)','obsdoe.observe(proc,root,QEMU_PATH,argv[0],logging_sink)')
    once('    r.update(kernel)\n    for f in (out,err,trace):','    r.update(kernel)\n    if label=="shm-liveness":r["observerReceipt"]=obsdoe.trace_receipt(observer,cmd,raw,host,trace.is_file(),QEMU_PATH)\n    for f in (out,err,trace):')
    once('logging_present=False,shm_present=False):','logging_present=False,shm_present=False,observer=None):')
    once('else "shm-consumer",logging_sink=sink)','else "shm-consumer",logging_sink=sink,observer=observer)')
    once('                    report["shmWitness"]=shmdoe.facts(g,h,QEMU_PATH)\n                    report["shmInventory"]=shmdoe.inventory(root)\n                    report["guestStartup"]=logdoe.guest_startup(g)\n                    report["loggingWitness"]=logdoe.connection_facts(g,h,QEMU_PATH)', '''                    both=mode!="shm-liveness" or (obsdoe.factors(observer)[0]!="NONE" and obsdoe.factors(observer)[1])
                    report["shmWitness"]=shmdoe.facts(g,h,QEMU_PATH) if both else {"status":"NOT_COLLECTED_BOTH"}
                    report["shmInventory"]=shmdoe.inventory(root)
                    report["guestStartup"]=logdoe.guest_startup(g) if mode!="shm-liveness" or obsdoe.factors(observer)[1] else {"status":"NOT_COLLECTED"}
                    report["loggingWitness"]=logdoe.connection_facts(g,h,QEMU_PATH) if both else {"status":"NOT_COLLECTED_BOTH"}''')
    once('if mode=="shm-liveness":r["design"].update(observationWindowSeconds=8,passiveKernelIdentityWitness=True)', '''if mode=="shm-liveness":
                    cells=obsdoe.schedule(target)
                    r["design"]={"factor":"HOST_GUEST_OBSERVER_FACTORIAL","fixedLoggingCapture":True,"freshNamespacePerTrial":True,"repetitionsPerLevel":2,"order":"RANDOM_FIRST_BLOCK_REVERSED_SECOND","observationWindowSeconds":8,"passiveKernelIdentityWitness":True}''')
    once('"1" if cell.get("shmPresent") else "0"],','"1" if cell.get("shmPresent") else "0",cell.get("observer", "NONE_OFF")],')
    once('if mode in ("shm-doe","shm-liveness"):r["comparison"]=shmdoe.evaluate(r["replicates"],require_liveness=mode=="shm-liveness")','if mode=="shm-doe":r["comparison"]=shmdoe.evaluate(r["replicates"])\n            if mode=="shm-liveness":r["comparison"]=obsdoe.evaluate(r["replicates"],target)')
    once('len(sys.argv)>12 and sys.argv[12]=="1"))','len(sys.argv)>12 and sys.argv[12]=="1",sys.argv[13] if len(sys.argv)>13 else None))')
    compile(s,str(path),'exec');path.write_text(s);shutil.copyfile(__file__,path.with_name('observer_doe.py'))
    print('Observer adapter blob:',gitblob(path.read_bytes()))

def selftest():
    cmd=['strace','-f','-e','trace=execve','--','python','child','qemu','-cpu','max','-strace','/guest']
    for level in LEVELS:
        h,g=factors(level);c=command(cmd,level)
        assert (c[0]=='strace')==(h!='NONE') and ('-strace' in c)==g
        assert any(EXTRA in x for x in c)==(h=='LINEAGE')
        assert c[-1]=='/guest' and cmd[-2]=='-strace'
    for target in ('7590','3000'):
        a=schedule(target);assert len(a)==16 and a==schedule(target)
        assert [(x['observer'],x['shmPresent']) for x in a[:8]]==list(reversed([(x['observer'],x['shmPresent']) for x in a[8:]]))
        assert collections.Counter((x['observer'],x['shmPresent']) for x in a)==collections.Counter({**{(x,True):2 for x in LEVELS},('NONE_OFF',False):2,('LINEAGE_ON',False):2})
    f={'foreignQemuArgv':0,'unreadableProcEntries':0};k=(10,1);z=(10,2)
    a=({k:set()},{},f);b=({z:set()},{},f);e=({}, {}, f);ms=[6500,7500,8000]
    assert late_status([a,a,a],ms)=='STABLE_LATE_TARGET'
    assert late_status([e,e,e],ms)=='NO_LATE_TARGET_OBSERVED'
    assert late_status([a,b,a],ms)=='UNCERTAIN'
    assert late_status([e,e,e],[1,2,3])=='UNCERTAIN'
    assert late_status([a,a,({k:set()},{},dict(f,foreignQemuArgv=1))],ms)=='UNCERTAIN'
    for invalid in ('unknown','NONE',None):
        try:command(cmd,invalid)
        except ValueError:pass
        else:raise AssertionError('unrecognized mode')
    print('Observer design controls: 16 groups passed')
    from copy import deepcopy
    rows=[]
    for p in schedule('3000'):
        h,g=factors(p['observer']);present=p['shmPresent']
        sample=dict(f,exactProviderProcesses=int(present))
        rows.append(dict(p,namespaceExitCode=0,observation={'status':'OBSERVED_SHM_DOE','sameUidConnectProbe':'SUCCESS','socketRetired':True,'namespaceRetired':True,
            'shmTreatment':{'present':present,'sameUidProbe':'MAPPED_WRITE_READBACK' if present else 'ENOENT','initiallyEmpty':True,'noFabricatedState':True},
            'capture':{'receiveBudgetReached':False,'truncatedDatagrams':0,'replySent':False,'payloadPersisted':False,'receivedDatagrams':2},
            'consumer':{'launcherReaped':True,'traceAtByteLimit':False,'exitCode':-15 if present else 1,
                'observerReceipt':{'level':p['observer'],'hostMode':h,'guestTrace':g,'hostTracePresent':h!='NONE','hostTargetExecObserved':True if h!='NONE' else None,'guestSyscallLines':1 if g else None,'launcherRole':'HOST_TRACER' if h!='NONE' else 'QEMU_LAUNCHER'},
                'kernelLivenessWitness':{'allNamespaceChildrenRetired':True,'launcherReaped':True,'samples':[sample]*3,'sampleMilliseconds':ms,'earlySamples':[sample]*3,'lateStatus':'STABLE_LATE_TARGET' if present else 'NO_LATE_TARGET_OBSERVED','stableTargetLivenessAdmitted':present,'stableProviderIncarnations':int(present),'stableSocketOwnershipPairs':0,'launcherExitBeforeRetirement':None if present else 1}}}))
    assert len(evaluate(rows,'3000')['cells'])==16
    for path,bad in [
        (('observer',),'UNKNOWN'),(('namespaceExitCode',),2),
        (('observation','namespaceRetired'),False),
        (('observation','shmTreatment','initiallyEmpty'),False),
        (('observation','capture','payloadPersisted'),True),
        (('observation','consumer','traceAtByteLimit'),True),
        (('observation','consumer','observerReceipt','level'),'UNKNOWN'),
        (('observation','consumer','kernelLivenessWitness','sampleMilliseconds'),[1,2,3]),
        (('observation','consumer','kernelLivenessWitness','stableProviderIncarnations'),999)]:
        m=deepcopy(rows);d=m[0]
        for k in path[:-1]:d=d[k]
        d[path[-1]]=bad
        try:evaluate(m,'3000')
        except ValueError:pass
        else:raise AssertionError(path)
    print('Receipt controls: 1 positive, 9 negatives passed')

def validate(path):
    r=json.loads(pathlib.Path(path).read_text());assert r['status']=='OBSERVED_SHM_DOE'
    assert r['nativeMesh'] is False and r['serviceReadyVerified'] is False
    assert r['stockImageUnchanged'] and r['selectedComponentsUnchanged'] and r['providerUnchanged']
    got=evaluate(r['replicates'],r['target']);assert got==r['comparison']
    print('Observer factorial observations:',json.dumps(got,sort_keys=True))

if __name__=='__main__':{'selftest':selftest,'augment':augment,'validate':validate}[sys.argv[1]](*sys.argv[2:])
