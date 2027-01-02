#!/usr/bin/env python3
"""D0b: original IPC provider startup observation, not service readiness.

Fixed public firmware subjects; original unit entrypoint only. Read-only stock
root, isolated namespaces, nonroot target, no host network, no mock service.
Only counts and fixed verdicts are emitted. No endpoint strings or raw traces.
"""
import collections,json,os,pathlib,re,resource,shlex,shutil,signal,subprocess,sys,tempfile,time,unittest
from census import TARGETS,extract,digest,MAX_ENTRIES
from abi import PINS,metadata
from loader import UNIT_PINS,index_root,contained_regular,elf_identity,machine_matches,interpreter,unit_facts,guest_name,Audit
from native_probe import QEMU_PATH,MAX_TRACE,verify_scope,prepare_mounts,trace_facts
from ipc_witness import host_connects,guest_connects,PATH,MAX_LINES
from provider_diagnostics import EXTRA_TRACE,summarize_host,summarize_guest,unit_order
from inventory_screen import install_inventory,predecessor_audit
from runtime_screen import install_runtime,verify_stock_var,pid_candidates,pidfile_facts
from tmp_screen import install_tmp,stock_alias
from cohort_screen import schedule,evaluate,consumer_facts
from kernel_witness import observe as observe_kernel,namespace_children,retire
from lineage_witness import EXTRA_LINEAGE_TRACE,lineage_facts
from owner_reference import screen as reference_screen
from resource_class import facts as resource_facts
import logging_doe as logdoe
import shm_doe as shmdoe

P=pathlib.Path
PROVIDER_PINS=("a4ac19dc264eb2605f42e8e5ea4ec37fea112642853031b566c91cedd1b9b71c",
               "da0b51b0cbb828c99baf210770fdf7a3b44da820a14699d0e7b420e005f5790b")
UNIT_PIN="6ed96c0646109cca73081aeb8b5fe409fb421f0069e7b4a6f51928591a258816"
LINE=re.compile(r"^\s*(\d+)\s+(socket|bind|listen|close|dup|dup2|dup3|fcntl)\((.*)\)\s+=\s+(-?\d+)(?:\s+([A-Z][A-Z0-9_]+))?")
ERRNOS={"EROFS","EACCES","EPERM","ENOENT","EADDRINUSE","EINVAL","ENOTSOCK","EAFNOSUPPORT","ENOSPC","ENOMEM"}
TRACE="execve,socket,connect,bind,listen,close,dup,dup2,dup3,fcntl,exit,exit_group"
DURATION=3

def provider_admission(root,mesh,idx):
    found={"avmipcd":[],"avmipcd.service":[]};count=0;unit_names=set()
    for folder,dirs,files in os.walk(root,followlinks=False):
        dirs[:]=sorted(n for n in dirs if not (P(folder)/n).is_symlink())
        for name in sorted(files):
            count+=1
            if count>MAX_ENTRIES:raise ValueError("entry budget")
            if name.endswith((".service",".target",".mount")):unit_names.add(name)
            if name in found:
                p=P(folder)/name
                if not p.is_symlink() and p.is_file():found[name].append(p)
    if any(len(v)!=1 for v in found.values()):raise ValueError("provider cardinality")
    exe,unit=found["avmipcd"][0],found["avmipcd.service"][0]
    if digest(exe)!=PROVIDER_PINS[idx] or digest(unit)!=UNIT_PIN:raise ValueError("provider pin")
    if not machine_matches(elf_identity(exe),elf_identity(mesh)):raise ValueError("provider ABI")
    section=None;directives=collections.defaultdict(list)
    for line in unit.read_text(encoding="utf-8").splitlines():
        s=line.strip()
        if not s or s.startswith(("#",";")):continue
        if s.endswith("\\"):raise ValueError("unit continuation")
        if s.startswith("[") and s.endswith("]"):section=s[1:-1]
        elif "=" in s:
            k,v=s.split("=",1);directives[(section,k.strip())].append(v.strip())
    entries=directives[("Service","ExecStart")]
    if len(entries)!=1:raise ValueError("entry cardinality")
    args=shlex.split(entries[0])
    if len(args)!=1 or not args[0].startswith("/") or contained_regular(root,args[0])[0]!=exe:
        raise ValueError("entry identity")
    fact={"providerPinMatched":True,"providerUnitPinMatched":True,"entrypointMatched":True,
          "entrypointArguments":0,"stockUnitType":next(iter(directives[("Service","Type")]),"simple"),
          "prePostDirectiveCount":sum(len(directives[("Service",k)]) for k in ("ExecStartPre","ExecStartPost")),
          "environmentDirectiveCount":sum(len(directives[("Service",k)]) for k in ("Environment","EnvironmentFile")),
          "runtimeDirectoryDirectiveCount":len(directives[("Service","RuntimeDirectory")]),
          "orderingDirectiveCount":sum(len(directives[("Unit",k)]) for k in ("After","Before")),
          "dependencyDirectiveCount":sum(len(directives[("Unit",k)]) for k in ("Wants","Requires","BindsTo","Requisite"))}
    if fact["stockUnitType"] not in ("simple","notify","forking","oneshot","exec","idle","dbus"):fact["stockUnitType"]="UNKNOWN"
    fact["orderingClasses"]=unit_order(directives[("Unit","After")],directives[("Unit","Before")],unit_names)
    return exe,fact

def bind_facts(raw,exe,expected):
    marker=re.compile(r"^\s*(\d+)\s+execve\("+re.escape(json.dumps(exe))+r",.*\)\s+=\s+0\s*$")
    producer=None;fds={};bound={};attempts=[];listens=set();gaps=0;foreign=0;exits=0
    for i,line in enumerate(raw.splitlines()):
        if i>=MAX_LINES:raise ValueError("trace budget")
        m=marker.match(line)
        if m:
            if producer is not None:raise ValueError("multiple target execs")
            producer=int(m[1]);continue
        if producer is None:continue
        if line.lstrip().startswith(str(producer)+" ") and ("+++ exited with" in line or "+++ killed by" in line):exits+=1
        if "<unfinished ...>" in line or "resumed>" in line:
            if re.search(r"\b(?:socket|bind|listen|close|dup|fcntl)\b",line):gaps+=1
            continue
        m=LINE.match(line)
        if not m:continue
        pid,name,args,ret,err=m.groups();pid=int(pid);ret=int(ret)
        if pid!=producer:
            if name in ("socket","bind","listen"):foreign+=1
            continue
        if name=="socket" and ret>=0:
            fds[ret]="UNIX" if args.split(",",1)[0].strip() in ("AF_UNIX","AF_LOCAL") else "OTHER"
            bound.pop(ret,None);continue
        try:fd=int(args.split(",",1)[0])
        except ValueError:gaps+=1;continue
        if name=="close" and ret==0:
            fds.pop(fd,None);bound.pop(fd,None)
        elif name in ("dup","dup2","dup3") and ret>=0 or name=="fcntl" and ret>=0 and "F_DUPFD" in args:
            fds[ret]=fds.get(fd,"UNKNOWN")
            if fd in bound:bound[ret]=bound[fd]
            else:bound.pop(ret,None)
        elif name=="bind":
            p=PATH.search(args) if re.search(r"\bsa_family=AF_(?:UNIX|LOCAL)\b",args) else None
            endpoint=p[1] if p and not any(x in (".","..") for x in p[1].split("/")) else None
            state="SUCCESS" if ret==0 else err if err in ERRNOS else "OTHER"
            tracked=fds.get(fd)=="UNIX"
            attempts.append((endpoint,state,tracked))
            if endpoint is not None and tracked and ret==0:bound[fd]=endpoint
        elif name=="listen" and ret==0 and fd in bound:listens.add(bound[fd])
    valid=producer is not None and not gaps and not foreign
    matched=[x for x in attempts if x[0] in expected and x[2]]
    return {"targetExecObserved":producer is not None,"traceContinuity":bool(valid),
            "targetExitWitnesses":exits,"foreignSocketBindListenLines":foreign,"traceGaps":gaps,
            "bindAttempts":len(attempts),"bindResults":dict(collections.Counter(x[1] for x in attempts)),
            "decodedUnixBindAttempts":sum(x[0] is not None for x in attempts),
            "consumerEndpointBindAttempts":len(matched),
            "consumerEndpointBindResults":dict(collections.Counter(x[1] for x in matched)),
            "consumerEndpointBindWitness":bool(valid and any(x[1]=="SUCCESS" for x in matched)),
            "consumerEndpointListenWitness":bool(valid and listens&expected),
            "endpointOwnerVerified":False,"serviceReadyVerified":False}

def capture(root,uid,gid,last_cap,cpu,argv,scratch,label,endpoints=(),during=None,logging_sink=None):
    out=scratch/(label+".out");err=scratch/(label+".err");trace=scratch/(label+".host")
    ops=TRACE+(","+EXTRA_TRACE+","+EXTRA_LINEAGE_TRACE if label=="provider" else ",open,openat,mkdir,mkdirat,access,faccessat,faccessat2,stat,newfstatat,unlink,unlinkat,link,linkat,rename,renameat" if label in ("shm-consumer","shm-liveness") else "")
    cmd=["strace","-f","-q","-s","256","-e","trace="+ops,"-o",str(trace),"--",sys.executable,
         str(P(__file__).with_name("native_probe.py").resolve()),"child",str(root),str(uid),str(gid),str(last_cap),
         QEMU_PATH,"-cpu",cpu,"-strace",*argv]
    def limits():
        resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_TRACE,MAX_TRACE));resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    running=False;kernel={}
    start=time.monotonic()
    with out.open("wb") as o,err.open("wb") as e:
        proc=subprocess.Popen(cmd,stdout=o,stderr=e,stdin=subprocess.DEVNULL,close_fds=True,start_new_session=True,
                              env={"PATH":"/usr/bin:/bin","LANG":"C","LC_ALL":"C","HOME":"/"},preexec_fn=limits)
        if label=="provider":
            running,kernel=observe_kernel(proc,root,QEMU_PATH,argv[0],endpoints,DURATION,during)
        elif label=="shm-liveness":
            running,kernel=shmdoe.observe_liveness(proc,root,QEMU_PATH,argv[0],logging_sink)
        else:
            try:
                if label in ("logging-consumer","shm-consumer"):logdoe.wait(proc,DURATION,logging_sink)
                else:proc.wait(timeout=DURATION)
            except subprocess.TimeoutExpired:
                running=True
                if label=="shm-consumer":
                    kernel["boundedRetirement"]=retire(proc)
                else:
                    try:os.killpg(proc.pid,signal.SIGTERM)
                    except ProcessLookupError:pass
                    try:proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        try:os.killpg(proc.pid,signal.SIGKILL)
                        except ProcessLookupError:pass
                        proc.wait(timeout=2)
    if logging_sink is not None:logging_sink.drain()
    raw=err.read_bytes()[:MAX_TRACE].decode("utf-8","replace")
    host=trace.read_bytes()[:MAX_TRACE].decode("utf-8","replace") if trace.is_file() else ""
    r={"exitCode":proc.returncode,"runningAtObservation":running,"launcherReaped":proc.poll() is not None,
       "elapsedMilliseconds":round((time.monotonic()-start)*1000),
       "traceAtByteLimit":err.stat().st_size>=MAX_TRACE or (trace.is_file() and trace.stat().st_size>=MAX_TRACE)}
    r.update(kernel)
    for f in (out,err,trace):
        if f.is_file():f.unlink()
    return raw,host,r

def helper(root,target,uid,gid,result,runtime,tmp_present,provider_present,mode="cohort",logging_present=False,shm_present=False):
    report={"status":"NOT_QUALIFIED","nativeMesh":False,"serviceReadyVerified":False,
            "creLiveAdapterVerified":False,"providerReadyVerified":False}
    idx=0 if target=="7590" else 1
    try:
        if os.geteuid()!=0 or uid==0 or gid==0:raise ValueError("identity")
        report["initialIsolation"]=verify_scope()
        report["inventory"]=install_inventory(False)
        last_cap=int(P("/proc/sys/kernel/cap_last_cap").read_text())
        if not 0<=last_cap<=63:raise ValueError("capability budget")
        names,_=index_root(root)
        if len(names["meshd"])!=1:raise ValueError("mesh cardinality")
        mesh=names["meshd"][0]
        if digest(mesh)!=PINS["meshd"][idx]:raise ValueError("mesh pin")
        provider,admission=provider_admission(root,mesh,idx);report["providerAdmission"]=admission
        cpu="24KEc" if idx==0 else "max"
        candidates=pid_candidates(provider)
        if not candidates:raise ValueError("no source-bound PID file literal")
        report.update(prepare_mounts(root))
        report["runtimeTreatment"]=install_runtime(root,runtime,uid,gid)
        report["tmpTreatment"]=install_tmp(root,tmp_present,uid,gid)
        with tempfile.TemporaryDirectory(prefix="provider-witness-") as d:
            s=P(d)
            cg,ch,ctl=capture(root,uid,gid,last_cap,cpu,["/bin/busybox","true"],s,"control")
            ctl["guestSyscallLines"]=trace_facts(cg,root,idx)["guestSyscallLines"];report["control"]=ctl
            if ctl["exitCode"]!=0 or not ctl["guestSyscallLines"] or ctl["traceAtByteLimit"]:raise ValueError("control refused")
            if mode in ("shm-doe","shm-liveness"):
                report["shmTreatment"]=shmdoe.install(root,shm_present,uid,gid,last_cap)
                path=logdoe.verify_mount(root)
                if namespace_children():raise ValueError("unexpected children")
                sink=logdoe.Sink(path)
                try:
                    report["sameUidConnectProbe"]=logdoe.probe(root,uid,gid,last_cap,sink)
                    if report["sameUidConnectProbe"]!="SUCCESS":raise ValueError("logging availability")
                    g,h,m=capture(root,uid,gid,last_cap,cpu,[guest_name(root,mesh)],s,"shm-liveness" if mode=="shm-liveness" else "shm-consumer",logging_sink=sink)
                    report["consumer"]=m
                    report["shmWitness"]=shmdoe.facts(g,h,QEMU_PATH)
                    report["shmInventory"]=shmdoe.inventory(root)
                    report["guestStartup"]=logdoe.guest_startup(g)
                    report["loggingWitness"]=logdoe.connection_facts(g,h,QEMU_PATH)
                    report["capture"]=sink.report()
                finally:sink.close()
                report["socketRetired"]=not path.exists() and not path.is_symlink()
                report["namespaceRetired"]=not namespace_children()
                report["status"]="OBSERVED_SHM_DOE"
                result.write_text(json.dumps(report,sort_keys=True)+"\n")
                return 0
            if mode=="logging-doe":
                path=logdoe.verify_mount(root)
                if namespace_children():raise ValueError("unexpected children")
                sink=logdoe.Sink(path) if logging_present else None
                try:
                    report["sameUidConnectProbe"]=logdoe.probe(root,uid,gid,last_cap,sink)
                    if report["sameUidConnectProbe"]!=("SUCCESS" if logging_present else "ENOENT"):
                        raise ValueError("logging availability admission")
                    g,h,m=capture(root,uid,gid,last_cap,cpu,[guest_name(root,mesh)],s,"logging-consumer",logging_sink=sink)
                    report["consumer"]=m
                    report["loggingWitness"]=logdoe.connection_facts(g,h,QEMU_PATH)
                    report["guestStartup"]=logdoe.guest_startup(g)
                    report["capture"]=sink.report() if sink else {"receivedDatagrams":0,"receivedBytes":0,"truncatedDatagrams":0,"receiveBudgetReached":False,"replySent":False,"payloadPersisted":False,"stockLoggerExecuted":False}
                finally:
                    if sink is not None:sink.close()
                report["socketRetired"]=not path.exists() and not path.is_symlink()
                report["namespaceRetired"]=not namespace_children()
                report["status"]="OBSERVED_LOGGING_DOE"
                result.write_text(json.dumps(report,sort_keys=True)+"\n")
                return 0
            g,h,m=capture(root,uid,gid,last_cap,cpu,[guest_name(root,mesh)],s,"consumer")
            gs=guest_connects(g);pid,hs,scope=host_connects(h,QEMU_PATH)
            endpoints={x[4] for x in hs if x[4] is not None}
            ok=bool(gs and hs and scope["targetExecObserved"] and not scope["foreignSocketOrConnectLines"] and
                    not scope["unfinishedOrResumedLines"] and not m["traceAtByteLimit"] and
                    len({x[0] for x in gs})==1 and [(fd,state) for _,fd,state in gs]==[(fd,state) for fd,state,_,_,_ in hs] and
                    all(x[2]=="UNIX" and x[3]=="UNIX" and x[4] is not None for x in hs))
            m.update(guestConnects=len(gs),hostConnects=len(hs),orderedWitnessMatched=ok,
                     distinctDecodedEndpoints=len(endpoints),hostConnectResults=dict(collections.Counter(x[1] for x in hs)))
            report["consumer"]=m
            if not m["launcherReaped"] or m["traceAtByteLimit"]:raise ValueError("consumer observation incomplete")
            if not ok:endpoints=set()
            if not ok or not endpoints:raise ValueError("baseline identity unavailable")
            if mode=="resource-class":
                if m["hostConnectResults"]!={"ENOENT":len(hs)} or namespace_children():
                    raise ValueError("missing resource or retirement not witnessed")
                report["resourceClass"]=resource_facts(h,QEMU_PATH)
                if not report["resourceClass"]["orderedDescriptorKindWitness"]:raise ValueError("resource kind witness")
                report["status"]="OBSERVED_RESOURCE_CLASS"
                result.write_text(json.dumps(report,sort_keys=True)+"\n")
                return 0
            if mode=="owner-reference":
                if m["hostConnectResults"]!={"ENOENT":len(hs)} or namespace_children():
                    raise ValueError("missing resource or retirement not witnessed")
                report["referenceScreen"]=reference_screen(root,endpoints,mesh,provider,QEMU_PATH)
                if namespace_children():raise ValueError("unexpected child")
                report["status"]="OBSERVED_REFERENCE_SCREEN"
                result.write_text(json.dumps(report,sort_keys=True)+"\n")
                return 0
            if mode!="cohort":raise ValueError("unsupported experiment mode")
            def repeat_consumer():
                g2,h2,m2=capture(root,uid,gid,last_cap,cpu,[guest_name(root,mesh)],s,"consumer-repeat")
                m2,e2=consumer_facts(g2,h2,m2,QEMU_PATH)
                return {"repeatConsumer":m2,"sameDecodedEndpointSetAsBaseline":bool(e2 and e2==endpoints)}
            if provider_present:
                pg,ph,p=capture(root,uid,gid,last_cap,cpu,[guest_name(root,provider)],s,"provider",endpoints,repeat_consumer)
                closure_audit=Audit(root,elf_identity(provider));closure_audit.closure(provider)
                closure_paths=tuple(x for x in closure_audit.cache if x!=provider)
                p.update(guestTrace=trace_facts(pg,root,idx),hostBindWitness=bind_facts(ph,QEMU_PATH,endpoints),
                         lineageWitness=lineage_facts(ph,QEMU_PATH,endpoints,candidates,root,provider,closure_paths))
                report["provider"]=p
                d=p["duringObservation"]
                if not d["executed"] or not d["availabilityAdmitted"] or not d.get("sameOwnershipAfter") or not p["retirementWitness"]["allNamespaceChildrenRetired"] or p["traceAtByteLimit"]:
                    raise ValueError("provider availability or retirement not witnessed")
                report.update(repeatConsumer=d["repeatConsumer"],sameDecodedEndpointSetAsBaseline=d["sameDecodedEndpointSetAsBaseline"],availabilityAdmitted=True)
            else:
                if namespace_children():raise ValueError("unexpected baseline processes")
                report.update(repeat_consumer(),availabilityAdmitted=True)
                if namespace_children():raise ValueError("repeat consumer retirement incomplete")
            c=report["repeatConsumer"]
            report["status"]="OBSERVED_COHORT" if c["launcherReaped"] and not c["traceAtByteLimit"] else "PARTIAL_COHORT"
    except Exception as e:report["errorClass"]=type(e).__name__
    result.write_text(json.dumps(report,sort_keys=True)+"\n")
    return 0

def main(target,out,donor,mode="cohort"):
    if mode not in ("cohort","owner-reference","resource-class","logging-doe","shm-doe","shm-liveness"):raise ValueError("unsupported experiment mode")
    version,url,size,pin,source=TARGETS[target];idx=0 if target=="7590" else 1
    r={"schema":("public.mesh-stock-reference-screen/v1" if mode=="owner-reference" else "public.mesh-resource-class/v1" if mode=="resource-class" else "public.mesh-logging-doe/v1" if mode=="logging-doe" else "public.mesh-shm-doe/v1" if mode in ("shm-doe","shm-liveness") else "public.mesh-original-consumer-cohort/v1"),"target":target,"status":"NOT_QUALIFIED",
       "sourceClass":source,"nativeMesh":False,"providerReadyVerified":False,"serviceReadyVerified":False,
       "creLiveAdapterVerified":False,"signatureVerified":False,"privateCustody":False}
    stage="admission"
    try:
        if os.geteuid()==0 or os.getegid()==0:raise ValueError("unprivileged acquisition required")
        sys.path.insert(0,str(donor/"scripts"))
        from fritz_qemu_user_probe import acquire_exact
        with tempfile.TemporaryDirectory(prefix="provider-probe-") as d:
            tmp=P(d);image=tmp/"image"
            stage="acquisition";r["imageIdentity"]=acquire_exact(image,url=url,expected_size=size,expected_sha256=pin)
            stage="extraction";choices=[]
            for root in extract(image,tmp):
                names,_=index_root(root)
                if all(len(names[k])==1 for k in [*PINS,*UNIT_PINS]):choices.append((root,names))
            if len(choices)!=1:raise ValueError("cohort root")
            root,names=choices[0];cohort={k:names[k][0] for k in PINS}
            if any(digest(p)!=PINS[k][idx] for k,p in cohort.items()) or any(digest(names[k][0])!=v for k,v in UNIT_PINS.items()):raise ValueError("cohort pin")
            r.update(componentPinsMatched=len(cohort),unitPinsMatched=len(UNIT_PINS))
            unit=unit_facts(root,names["meshd.service"][0],cohort["meshd"])
            if unit["entrypoint"]!="EXACT_PINNED_MESHD" or unit["argumentCount"]!=0:raise ValueError("consumer unit")
            stage="provider_admission";provider,admission=provider_admission(root,cohort["meshd"],idx)
            r["providerAdmission"]=admission
            r["staticProviderClosure"]=Audit(root,elf_identity(provider)).closure(provider)
            r["stockPredecessorAudit"]=predecessor_audit(root,provider,UNIT_PIN)
            verify_stock_var(root)
            stock_alias(root)
            candidates=pid_candidates(provider)
            if not candidates:raise ValueError("no source-bound PID file literal")
            r["runtimeSourceEvidence"]={"stockVarEmpty":True,"pidfileLiteralCandidates":len(candidates),"stockPredecessorExecuted":False}
            qemu=shutil.which("qemu-mips-static" if idx==0 else "qemu-arm-static")
            if not qemu or interpreter(metadata(P(qemu),"-l")) is not None:raise ValueError("static emulator")
            q=root/QEMU_PATH.lstrip("/")
            if q.exists() or q.is_symlink():raise ValueError("overlay collision")
            shutil.copyfile(qemu,q);q.chmod(0o555)
            stage="execution";r["replicates"]=[]
            r["design"]={"factor":"ORIGINAL_PROVIDER_SOCKET_AVAILABILITY","fixedRuntime":"PRESENT_RW","fixedTmpPresent":True,"seed":93+int(target),"freshNamespacePerTrial":True,"repetitionsPerLevel":2,"order":"RANDOM_FIRST_PAIR_REVERSED_SECOND","baselineConsumerFirst":True,"predecessorExecuted":False,"passiveKernelWitness":True}
            cells=schedule(target)
            if mode in ("shm-doe","shm-liveness"):
                r["design"]={"factor":"EMPTY_STANDARD_SHM_DIRECTORY","fixedLoggingCapture":True,"freshNamespacePerTrial":True,"seed":107+int(target),"repetitionsPerLevel":2,"order":"RANDOM_FIRST_PAIR_REVERSED_SECOND"}
                cells=shmdoe.schedule(target)
                if mode=="shm-liveness":r["design"].update(observationWindowSeconds=8,passiveKernelIdentityWitness=True)
            if mode=="logging-doe":
                r["design"]={"factor":"CONVENTIONAL_LOGGING_CAPTURE_AVAILABILITY","freshNamespacePerTrial":True,"fixedRuntime":"PRESENT_RW","fixedTmpPresent":True,"seed":105+int(target),"repetitionsPerLevel":2,"order":"RANDOM_FIRST_PAIR_REVERSED_SECOND","stockLoggerExecuted":False}
                cells=logdoe.schedule(target)
            if mode in ("owner-reference","resource-class"):
                r["design"]={"factor":"BOUNDED_STOCK_REFERENCE_SCREEN" if mode=="owner-reference" else "CONVENTIONAL_RESOURCE_CLASS_SCREEN","freshNamespacePerTrial":True,
                    "fixedRuntime":"PRESENT_RW","fixedTmpPresent":True,"originalConsumerBaseline":True,
                    "providerLaunched":False,"predecessorExecuted":False,"repetitions":1}
                cells=[{"block":1,"runtime":"PRESENT_RW","tmpPresent":True,"providerPresent":False}]
            for n,cell in enumerate(cells):
                result=tmp/("namespace-"+str(n)+".json")
                cp=subprocess.run(["sudo","-n","unshare","--net","--pid","--fork","--kill-child","--mount",
                    "--propagation","private","--mount-proc","--ipc","--uts",sys.executable,str(P(__file__).resolve()),
                    "namespace",str(root),target,str(os.getuid()),str(os.getgid()),str(result),cell["runtime"],"1" if cell["tmpPresent"] else "0","1" if cell["providerPresent"] else "0",mode,"1" if cell.get("loggingPresent") else "0","1" if cell.get("shmPresent") else "0"],
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=45)
                row={**cell,"rep":n+1,"namespaceExitCode":cp.returncode}
                if cp.returncode or not result.is_file():row["observation"]={"status":"NAMESPACE_REFUSED"}
                else:row["observation"]=json.loads(result.read_text())
                r["replicates"].append(row)
            stage="comparison"
            if mode=="cohort":r["comparison"]=evaluate(r["replicates"])
            if mode=="logging-doe":r["comparison"]=logdoe.evaluate(r["replicates"])
            if mode in ("shm-doe","shm-liveness"):r["comparison"]=shmdoe.evaluate(r["replicates"],require_liveness=mode=="shm-liveness")
            stage="integrity"
            r["stockImageUnchanged"]=digest(image)==pin
            r["selectedComponentsUnchanged"]=all(digest(p)==PINS[k][idx] for k,p in cohort.items())
            r["providerUnchanged"]=digest(provider)==PROVIDER_PINS[idx]
            if not all(r[k] for k in ("stockImageUnchanged","selectedComponentsUnchanged","providerUnchanged")):raise ValueError("stock drift")
            expected={"owner-reference":"OBSERVED_REFERENCE_SCREEN","resource-class":"OBSERVED_RESOURCE_CLASS","cohort":"OBSERVED_COHORT","logging-doe":"OBSERVED_LOGGING_DOE","shm-doe":"OBSERVED_SHM_DOE","shm-liveness":"OBSERVED_SHM_DOE"}[mode]
            r["status"]=expected if all(x["observation"]["status"]==expected for x in r["replicates"]) else "PARTIAL_PROVIDER_OBSERVATION"
    except Exception as e:r.update(errorClass=type(e).__name__,failureStage=stage)
    out.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print("PROVIDER_RECEIPT",json.dumps(r,sort_keys=True),flush=True)
    return 0 if r["status"] in ("OBSERVED_COHORT","OBSERVED_REFERENCE_SCREEN","OBSERVED_RESOURCE_CLASS","OBSERVED_LOGGING_DOE","OBSERVED_SHM_DOE") else 2

class Controls(unittest.TestCase):
    def trace(self,result="0",endpoint="/synthetic/socket"):
        return '11 execve("/.cre-qemu-static", ["x"], []) = 0\n11 socket(AF_UNIX, SOCK_STREAM, 0) = 3\n11 bind(3, {sa_family=AF_UNIX, sun_path="'+endpoint+'"}, 110) = '+result+'\n11 listen(3, 5) = 0\n11 +++ exited with 0 +++\n'
    def test_exact_endpoint(self):
        r=bind_facts(self.trace(),QEMU_PATH,{"/synthetic/socket"})
        self.assertTrue(r["consumerEndpointBindWitness"]);self.assertTrue(r["consumerEndpointListenWitness"])
        self.assertEqual(r["targetExitWitnesses"],1);self.assertFalse(r["serviceReadyVerified"])
        self.assertNotIn("synthetic",json.dumps(r))
    def test_readonly_failure(self):
        r=bind_facts(self.trace("-1 EROFS (Read-only file system)"),QEMU_PATH,{"/synthetic/socket"})
        self.assertEqual(r["consumerEndpointBindResults"],{"EROFS":1})
        self.assertFalse(r["consumerEndpointBindWitness"]);self.assertFalse(r["consumerEndpointListenWitness"])
    def test_other_path(self):
        r=bind_facts(self.trace(endpoint="/synthetic/other"),QEMU_PATH,{"/synthetic/socket"})
        self.assertEqual(r["consumerEndpointBindAttempts"],0)
    def test_closed_fd(self):
        s=self.trace().replace("11 listen","11 close(3) = 0\n11 listen")
        self.assertFalse(bind_facts(s,QEMU_PATH,{"/synthetic/socket"})["consumerEndpointListenWitness"])
    def test_foreign_or_gap(self):
        for suffix in ('12 bind(3, {sa_family=AF_UNIX, sun_path="/synthetic/socket"}, 110) = 0\n','11 bind(3, <unfinished ...>\n'):
            self.assertFalse(bind_facts(self.trace()+suffix,QEMU_PATH,{"/synthetic/socket"})["traceContinuity"])
    def test_actual_host_bind_listen(self):
        with tempfile.TemporaryDirectory() as d:
            p=P(d);exe=str(P(sys.executable).resolve());log=p/"host";sock=p/"socket"
            cmd=["strace","-f","-q","-s","256","-e","trace="+TRACE,"-o",str(log),"--",exe,"-c",
                 "import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(1); s.close()",str(sock)]
            subprocess.run(cmd,check=True,capture_output=True,timeout=10)
            r=bind_facts(log.read_text(),exe,{str(sock)})
            self.assertTrue(r["consumerEndpointBindWitness"]);self.assertTrue(r["consumerEndpointListenWitness"])

if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:unittest.main(argv=[sys.argv[0]])
    elif sys.argv[1]=="namespace":sys.exit(helper(P(sys.argv[2]),sys.argv[3],int(sys.argv[4]),int(sys.argv[5]),P(sys.argv[6]),sys.argv[7],sys.argv[8]=="1",sys.argv[9]=="1",sys.argv[10] if len(sys.argv)>10 else "cohort",len(sys.argv)>11 and sys.argv[11]=="1",len(sys.argv)>12 and sys.argv[12]=="1"))
    else:sys.exit(main(sys.argv[1],P(sys.argv[2]),P(sys.argv[3]),sys.argv[4] if len(sys.argv)>4 else "cohort"))
