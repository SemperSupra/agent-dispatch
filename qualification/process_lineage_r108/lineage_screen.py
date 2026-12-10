#!/usr/bin/env python3
"""Fact-only process-exit observer for an existing isolated trace harness."""
import collections, hashlib, json, pathlib, re, shutil, subprocess, sys, tempfile

BIRTHS = {'clone','clone3','fork','vfork'}
EXITS = re.compile(r'^\s*(\d+)\s+\+\+\+ (?:exited with (\d+)|killed by (SIG[A-Z0-9]+))\b.*\+\+\+\s*$')
PIN = '6570b44b2b1fffeba6377e9783fe06d0fc88582c'

def gitblob(b):
    return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()

def classify(calls, exits, executable, gaps):
    roots=[x for x in calls if x[3]=='execve' and x[4].startswith(json.dumps(executable)+',') and x[5]==0]
    result={'rootExecCount':len(roots),'tracePairGaps':gaps,'attributionAdmitted':False,'terminalCoverageComplete':False,
            'processBirths':0,'threadBirths':0,'unattributedCalls':0,'unattributedExits':0,'ambiguousBirths':0,
            'postExitCalls':0,'reexecs':0,'duplicateExits':0,'missingTerminalWitnesses':0,
            'rootTerminals':{},'processTerminals':{},'threadTerminals':{}}
    if len(roots)!=1:return result
    start,_,root,*_=roots[0]
    cs=[x for x in calls if x[0]>=start]
    terminal=[x for x in exits if x[0]>=start]
    first_exit={}
    for i,p,outcome in terminal:first_exit[p]=min(i,first_exit.get(p,i))
    members={root:(start,'root')};edges={};bad=set()
    for _ in range(256):
        changed=False
        for a,b,p,name,args,child,err in cs:
            if name not in BIRTHS or child<=0 or p not in members or a<members[p][0]:continue
            edge=(a,b,p,child)
            if child==root or first_exit.get(p,a+1)<a or first_exit.get(child,a+1)<a:
                bad.add(edge);continue
            if child in edges:
                if edges[child]!=edge:bad.add(edge)
                continue
            if len(members)>=256:raise ValueError('member budget')
            edges[child]=edge;members[child]=(a,'thread' if 'CLONE_THREAD' in args else 'process');changed=True
        if not changed:break
    else:raise ValueError('closure budget')
    result['ambiguousBirths']=len(bad)
    result['processBirths']=sum(k=='process' for _,k in members.values())
    result['threadBirths']=sum(k=='thread' for _,k in members.values())
    for a,b,p,name,args,ret,err in cs:
        if p not in members or a<members[p][0]:result['unattributedCalls']+=1;continue
        if a>first_exit.get(p,a):result['postExitCalls']+=1
        if name in ('execve','execveat') and ret==0 and (a,b,p,name,args,ret,err)!=roots[0]:result['reexecs']+=1
    hist={k:collections.Counter() for k in ('root','process','thread')};seen=set()
    for i,p,outcome in terminal:
        if p not in members or i<members[p][0]:result['unattributedExits']+=1;continue
        if p in seen:result['duplicateExits']+=1;continue
        seen.add(p);hist[members[p][1]][outcome]+=1
    result['missingTerminalWitnesses']=len(set(members)-seen)
    for k,v in hist.items():result[k+'Terminals']=dict(sorted(v.items()))
    result['attributionAdmitted']=not any(result[k] for k in ('tracePairGaps','unattributedCalls','unattributedExits','ambiguousBirths','postExitCalls','reexecs','duplicateExits'))
    result['terminalCoverageComplete']=result['attributionAdmitted'] and result['missingTerminalWitnesses']==0
    return result

def screen(raw,executable):
    # Reuse the pinned existing parser, including unfinished/resumed pairing.
    from lineage_witness import parsed
    calls, old_exits, gaps=parsed(raw)
    exits=[]
    for i,line in enumerate(raw.splitlines()):
        m=EXITS.match(line)
        if m:
            p,code,sig=m.groups();exits.append((i,int(p),'exit_'+code if code is not None else 'signal_'+sig))
    gaps+=len(set(old_exits)^set((i,p) for i,p,_ in exits))
    return classify(calls,exits,executable,gaps)

def selftest():
    exe='/synthetic/executable';r=(0,0,10,'execve',json.dumps(exe)+', []',0,None)
    b=(1,3,10,'clone','flags=SIGCHLD',11,None)
    t=(4,4,10,'clone','flags=CLONE_THREAD',12,None)
    e=[(5,11,'exit_7'),(6,12,'exit_0'),(7,10,'exit_0')]
    c=[r,b,t]
    out=classify(c,e,exe,0)
    assert out['terminalCoverageComplete'] and out['processBirths']==out['threadBirths']==1
    assert out['rootTerminals']=={'exit_0':1} and out['processTerminals']=={'exit_7':1} and out['threadTerminals']=={'exit_0':1}
    assert classify(c,e[:-1],exe,0)['attributionAdmitted'] and not classify(c,e[:-1],exe,0)['terminalCoverageComplete']
    for cc,ee,g in [(c,e,1),(c,e+[(8,20,'exit_0')],0),(c,e+[(8,10,'exit_0')],0),
                    (c+[(8,8,11,'openat','',3,None)],e,0),(c+[(8,8,11,'execve','"/other", []',0,None)],e,0),
                    (c+[(8,8,10,'clone','flags=SIGCHLD',11,None)],e,0),(c+[(2,2,20,'socket','',3,None)],e,0),
                    (c+[(8,8,20,'execve',json.dumps(exe)+', []',0,None)],e,0),
                    (c+[(2,2,10,'clone','flags=SIGCHLD',10,None)],e,0)]:
        assert not classify(cc,ee,exe,g)['attributionAdmitted']
    assert EXITS.match('123 +++ exited with 7 +++').groups()==('123','7',None)
    assert EXITS.match('123 +++ killed by SIGTERM +++').groups()==('123',None,'SIGTERM')
    print('Structural lifecycle controls: 14 passed')

def live_control():
    exe=str(pathlib.Path(sys.executable).resolve())
    with tempfile.TemporaryDirectory() as d:
        p=pathlib.Path(d)/'trace'
        program='import os\np=os.fork()\nif p==0: os._exit(7)\nos.waitpid(p,0)'
        subprocess.run(['strace','-f','-q','-s','256','-e','trace=execve,execveat,clone,clone3,fork,vfork,exit,exit_group','-o',str(p),'--',exe,'-c',program],check=True,capture_output=True,timeout=10)
        r=screen(p.read_text(),exe)
        assert r['terminalCoverageComplete'] and r['processBirths']==1 and r['rootTerminals']=={'exit_0':1} and r['processTerminals']=={'exit_7':1},r
        print('Actual fork/exit observer control:',json.dumps(r,sort_keys=True))

def augment(path):
    path=pathlib.Path(path);before=path.read_bytes()
    if gitblob(before)!=PIN:raise ValueError('provider source pin mismatch')
    text=before.decode('utf-8')
    def once(old,new):
        nonlocal text
        if text.count(old)!=1:raise ValueError('unexpected source context')
        text=text.replace(old,new)
    once('    cmd=["strace","-f","-q","-s","256","-e","trace="+ops,',
         '    if label=="shm-liveness":ops+=",clone,clone3,fork,vfork,execveat"\n    cmd=["strace","-f","-q","-s","256","-e","trace="+ops,')
    once('    r.update(kernel)\n    for f in (out,err,trace):',
         '    r.update(kernel)\n    if label=="shm-liveness":\n        from lineage_screen import screen\n        r["lineageScreen"]=screen(host,QEMU_PATH)\n    for f in (out,err,trace):')
    compile(text,str(path),'exec');path.write_bytes(text.encode('utf-8'))
    shutil.copyfile(__file__,path.with_name('lineage_screen.py'))
    print('Provider adapter blob:',gitblob(path.read_bytes()))

def validate(path):
    obj=json.loads(pathlib.Path(path).read_text());assert obj['status']=='OBSERVED_SHM_DOE'
    assert obj['nativeMesh'] is False and obj['serviceReadyVerified'] is False
    assert obj['stockImageUnchanged'] and obj['selectedComponentsUnchanged'] and obj['providerUnchanged']
    rows=obj['replicates'];assert len(rows)==4
    summary=[]
    for row in rows:
        c=row['observation']['consumer'];r=c['lineageScreen'];assert r['rootExecCount']==1
        assert c['launcherReaped'] and not c['traceAtByteLimit']
        summary.append({'shmPresent':row['shmPresent'],'exitCode':c['exitCode'],'runningAtObservation':c['runningAtObservation'],'lineage':r})
    print('Native lifecycle observations:',json.dumps(summary,sort_keys=True))

if __name__=='__main__':
    {'selftest':selftest,'live-control':live_control,'augment':augment,'validate':validate}[sys.argv[1]](*sys.argv[2:])
