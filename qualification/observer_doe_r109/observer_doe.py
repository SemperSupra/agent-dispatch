#!/usr/bin/env python3
"""Counterbalanced observer sensitivity experiment for an exact isolated runtime harness."""
import hashlib,itertools,json,os,pathlib,random,resource,shutil,subprocess,sys,time
P=pathlib.Path
PIN="6570b44b2b1fffeba6377e9783fe06d0fc88582c"
MODES=tuple(h+"-"+g for h,g in itertools.product(("none","base","lineage"),("off","on")))
TIMES=(0.2,0.5,2.0,4.0,6.5,7.5,8.0)

def gitblob(data):
    return hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()

def schedule(target):
    a=list(MODES);random.Random(109+int(target)).shuffle(a)
    return [{"block":b,"observer":v,"runtime":"PRESENT_RW","tmpPresent":True,
             "providerPresent":False,"loggingPresent":True,"shmPresent":True}
            for b,order in ((1,a),(2,list(reversed(a)))) for v in order]

def flags(mode):
    if mode not in MODES:raise ValueError("observer mode")
    h,g=mode.split("-")
    return h,g=="on"

def classify(w,host_exec):
    ss=w["samples"];ts=w["sampleMilliseconds"]
    if len(ss)!=len(TIMES) or len(ts)!=len(TIMES) or any(t<round(s*1000) for t,s in zip(ts,TIMES)):
        return "UNKNOWN"
    late=ss[-3:]
    if any(x["foreignQemuArgv"] or x["unreadableProcEntries"] for x in late):
        return "UNKNOWN"
    if w["stableProviderIncarnations"]>0 and all(x["exactProviderProcesses"]>0 for x in late):
        return "STABLE_LATE_TARGET"
    if all(x["exactProviderProcesses"]==0 for x in late):
        return "LATE_ABSENT" if host_exec or any(x["exactProviderProcesses"]>0 for x in ss) else "IDENTITY_UNOBSERVED"
    return "UNSTABLE_LATE_TARGET"

def capture(root,uid,gid,last_cap,cpu,argv,scratch,sink,mode,idx,base_ops):
    from native_probe import QEMU_PATH,MAX_TRACE,trace_facts
    from kernel_witness import namespace_children,snapshot,repeat_facts,retire
    from ipc_witness import host_connects
    if os.getpid()!=1 or namespace_children():raise ValueError("namespace boundary")
    host,guest=flags(mode)
    out=scratch/"observer.out";err=scratch/"observer.err";trace=scratch/"observer.host"
    command=[sys.executable,str(P(__file__).with_name("native_probe.py").resolve()),"child",str(root),str(uid),str(gid),str(last_cap),
             QEMU_PATH,"-cpu",cpu,*(["-strace"] if guest else []),*argv]
    if host!="none":
        ops=base_ops+(",clone,clone3,fork,vfork,execveat" if host=="lineage" else "")
        command=["strace","-f","-q","-s","256","-e","trace="+ops,"-o",str(trace),"--",*command]
    def limits():
        resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_TRACE,MAX_TRACE))
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    samples=[];times=[];started=None
    with out.open("wb") as o,err.open("wb") as e:
        proc=subprocess.Popen(command,stdout=o,stderr=e,stdin=subprocess.DEVNULL,close_fds=True,start_new_session=True,
            env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","HOME":"/"},preexec_fn=limits)
        started=time.monotonic()
        try:
            # Do not stop on launcher exit: descendants can still be active.
            for bound in TIMES:
                while time.monotonic()-started<bound:
                    proc.poll();sink.drain();time.sleep(.02)
                sink.drain()
                samples.append(snapshot(root,QEMU_PATH,argv[0],set()))
                times.append(round((time.monotonic()-started)*1000))
            before=proc.poll()
            late=repeat_facts(samples[-3:])
        finally:
            retirement=retire(proc)
    sink.drain()
    host_raw=trace.read_bytes()[:MAX_TRACE].decode("utf-8","replace") if trace.is_file() else ""
    guest_raw=err.read_bytes()[:MAX_TRACE].decode("utf-8","replace")
    observed=host_connects(host_raw,QEMU_PATH)[2]["targetExecObserved"] if host_raw else False
    count=trace_facts(guest_raw,root,idx)["guestSyscallLines"] if guest else None
    caps=any(p.is_file() and p.stat().st_size>=MAX_TRACE for p in (out,err,trace))
    result={"observer":mode,"hostTraceLevel":host,"guestTraceEnabled":guest,
            "hostTraceFileProduced":trace.is_file(),"hostTargetExecObserved":observed,
            "guestSyscallLines":count,"traceAtByteLimit":caps,
            "launcherExitBeforeRetirement":before,"launcherActiveAtBound":before is None,
            "launcherExitAfterRetirement":proc.returncode,"retirement":retirement,
            "kernelWitness":{"samples":[v[2] for v in samples],"sampleMilliseconds":times,
                             "stableProviderIncarnations":late["stableProviderIncarnations"],
                             "stableSocketOwnershipPairs":late["stableSocketOwnershipPairs"]},
            "serviceReadyVerified":False}
    result["targetOutcome"]=classify(result["kernelWitness"],observed)
    for p in (out,err,trace):
        if p.is_file():p.unlink()
    return result

def evaluate(rows,target):
    plan=schedule(target)
    if len(rows)!=len(plan) or [(r["block"],r["observer"]) for r in rows]!=[(r["block"],r["observer"]) for r in plan]:
        raise ValueError("balanced order")
    cells=[]
    for r in rows:
        o=r["observation"];c=o["consumer"];t=o["shmTreatment"];d=o["capture"]
        h,g=flags(r["observer"])
        if (r["namespaceExitCode"]!=0 or o["status"]!="OBSERVED_SHM_DOE"
            or t["present"] is not True or t["sameUidProbe"]!="MAPPED_WRITE_READBACK"
            or t["initiallyEmpty"] is not True or t["noFabricatedState"] is not True
            or o["sameUidConnectProbe"]!="SUCCESS" or o["socketRetired"] is not True or o["namespaceRetired"] is not True
            or c["observer"]!=r["observer"] or c["hostTraceLevel"]!=h or c["guestTraceEnabled"] is not g
            or c["hostTraceFileProduced"] is not (h!="none")
            or (h!="none" and c["hostTargetExecObserved"] is not True)
            or (g and not c["guestSyscallLines"]) or (not g and c["guestSyscallLines"] is not None)
            or c["traceAtByteLimit"] is not False
            or c["retirement"]["allNamespaceChildrenRetired"] is not True
            or c["retirement"]["launcherReaped"] is not True
            or d["receiveBudgetReached"] is not False or d["replySent"] is not False or d["payloadPersisted"] is not False
            or c["serviceReadyVerified"] is not False):
            raise ValueError("observer treatment incomplete")
        if classify(c["kernelWitness"],c["hostTargetExecObserved"])!=c["targetOutcome"]:raise ValueError("classification")
        cells.append({"block":r["block"],"observer":r["observer"],"targetOutcome":c["targetOutcome"],
                      "launcherExitBeforeRetirement":c["launcherExitBeforeRetirement"],
                      "stableProviderIncarnations":c["kernelWitness"]["stableProviderIncarnations"],
                      "stableSocketOwnershipPairs":c["kernelWitness"]["stableSocketOwnershipPairs"],
                      "receivedDatagrams":d["receivedDatagrams"]})
    groups={v:[x["targetOutcome"] for x in cells if x["observer"]==v] for v in MODES}
    return {"cells":cells,"outcomesByTreatment":groups,"allCoarseOutcomesEqual":len({x["targetOutcome"] for x in cells})==1,
            "observerNeutralityProven":False,"serviceReadyVerified":False,"nativeMeshVerified":False}

def augment(path):
    path=P(path);before=path.read_bytes()
    if gitblob(before)!=PIN:raise ValueError("provider source pin mismatch")
    text=before.decode()
    def once(old,new):
        nonlocal text
        if text.count(old)!=1:raise ValueError("unexpected source context")
        text=text.replace(old,new)
    once("import shm_doe as shmdoe\n","import shm_doe as shmdoe\nimport observer_doe as odoe\n")
    once('    idx=0 if target=="7590" else 1\n    try:', '    observer=None\n    if mode.startswith("shm-liveness:"):\n        mode,observer=mode.split(":",1);odoe.flags(observer)\n    idx=0 if target=="7590" else 1\n    try:')
    a='                    g,h,m=capture(root,uid,gid,last_cap,cpu,[guest_name(root,mesh)],s,"shm-liveness" if mode=="shm-liveness" else "shm-consumer",logging_sink=sink)\n'
    end='                    report["capture"]=sink.report()\n'
    i=text.index(a);j=text.index(end,i)
    old=text[i:j]
    new='                    if observer is not None:\n                        report["consumer"]=odoe.capture(root,uid,gid,last_cap,cpu,[guest_name(root,mesh)],s,sink,observer,idx,TRACE+",open,openat,mkdir,mkdirat,access,faccessat,faccessat2,stat,newfstatat,unlink,unlinkat,link,linkat,rename,renameat")\n                        report["shmInventory"]=shmdoe.inventory(root)\n                    else:\n'+''.join('    '+line for line in old.splitlines(keepends=True))
    once(old,new)
    once('                cells=shmdoe.schedule(target)\n','                cells=odoe.schedule(target) if mode=="shm-liveness" else shmdoe.schedule(target)\n')
    once('                if mode=="shm-liveness":r["design"].update(observationWindowSeconds=8,passiveKernelIdentityWitness=True)\n',
         '                if mode=="shm-liveness":\n                    r["schema"]="public.runtime-observer-doe/v1"\n                    r["design"]={"factor":"HOST_TRACE_LEVEL_X_GUEST_TRACE","fixedShmPresent":True,"fixedLoggingCapture":True,"freshNamespacePerTrial":True,"seed":109+int(target),"repetitionsPerLevel":2,"order":"RANDOM_FIRST_BLOCK_REVERSED_SECOND","observationWindowSeconds":8,"continueAfterLauncherExit":True}\n')
    once('            for n,cell in enumerate(cells):\n','            r["emulatorIdentity"]={"sha256":digest(P(qemu))}\n            for n,cell in enumerate(cells):\n')
    once('"1" if cell["providerPresent"] else "0",mode,"1" if cell.get("loggingPresent",False)', '"1" if cell["providerPresent"] else "0",mode+(":"+cell["observer"] if "observer" in cell else ""),"1" if cell.get("loggingPresent",False)') if '"1" if cell["providerPresent"] else "0",mode,"1" if cell.get("loggingPresent",False)' in text else once('"1" if cell["providerPresent"] else "0",mode,"1" if cell.get("loggingPresent")','"1" if cell["providerPresent"] else "0",mode+(":"+cell["observer"] if "observer" in cell else ""),"1" if cell.get("loggingPresent")')
    once('            if mode in ("shm-doe","shm-liveness"):r["comparison"]=shmdoe.evaluate(r["replicates"],require_liveness=mode=="shm-liveness")',
         '            if mode=="shm-doe":r["comparison"]=shmdoe.evaluate(r["replicates"])\n            if mode=="shm-liveness":r["comparison"]=odoe.evaluate(r["replicates"],target)')
    compile(text,str(path),"exec");path.write_bytes(text.encode())
    shutil.copyfile(__file__,path.with_name("observer_doe.py"))
    print("Provider adapter blob:",gitblob(path.read_bytes()))

def selftest():
    from copy import deepcopy
    for target in ("7590","3000"):
        p=schedule(target)
        assert len(p)==12 and [x["observer"] for x in p[:6]]==list(reversed([x["observer"] for x in p[6:]]))
        assert {x["observer"] for x in p[:6]}==set(MODES)
    for x in MODES:assert flags(x)[0] in ("none","base","lineage")
    try:flags("unknown");raise AssertionError("invalid admitted")
    except ValueError:pass
    s={"exactProviderProcesses":2,"foreignQemuArgv":0,"unreadableProcEntries":0}
    w={"samples":[dict(s) for _ in TIMES],"sampleMilliseconds":[round(t*1000) for t in TIMES],"stableProviderIncarnations":2}
    assert classify(w,False)=="STABLE_LATE_TARGET"
    q=deepcopy(w);q["samples"][-1]["unreadableProcEntries"]=1;assert classify(q,True)=="UNKNOWN"
    q=deepcopy(w);q["sampleMilliseconds"][-1]=7000;assert classify(q,True)=="UNKNOWN"
    q=deepcopy(w);q["stableProviderIncarnations"]=0;assert classify(q,True)=="UNSTABLE_LATE_TARGET"
    for s in q["samples"][-3:]:s["exactProviderProcesses"]=0
    assert classify(q,False)=="LATE_ABSENT"
    for s in q["samples"]:s["exactProviderProcesses"]=0
    assert classify(q,False)=="IDENTITY_UNOBSERVED" and classify(q,True)=="LATE_ABSENT"
    print("Observer schedule and classification controls passed")

def validate(path):
    o=json.loads(P(path).read_text());assert o["status"]=="OBSERVED_SHM_DOE" and o["schema"]=="public.runtime-observer-doe/v1"
    assert o["stockImageUnchanged"] is True and o["selectedComponentsUnchanged"] is True and o["providerUnchanged"] is True
    assert o["serviceReadyVerified"] is False and o["nativeMesh"] is False
    result=evaluate(o["replicates"],o["target"]);assert result==o["comparison"]
    print("Observer DOE outcomes:",json.dumps(result,sort_keys=True))

if __name__=="__main__":
    {"selftest":selftest,"augment":augment,"validate":validate}[sys.argv[1]](*sys.argv[2:])
