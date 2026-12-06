#!/usr/bin/env python3
"""Read-only, bounded stock ELF and post-parent lifecycle observation."""
import collections,hashlib,json,os,pathlib,re,struct,sys,tempfile,time
P=pathlib.Path
PINS={"debug_startup.py":"204de2ae49b656fff9778f71317a033c05a50ee5",
      "guest_debug_script.py":"56411a04af3ed4cf328a4659eb5d38892aab5f30"}

def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def replace(s,old,new):
    if s.count(old)!=1:raise ValueError("source context mismatch")
    return s.replace(old,new)

def offset(path,address,length):
    data=path.read_bytes()
    if data[:5]!=b"\x7fELF\x01" or data[5] not in (1,2):raise ValueError("ELF32")
    e="<" if data[5]==1 else ">"
    ph=struct.unpack_from(e+"I",data,28)[0];ents,n=struct.unpack_from(e+"HH",data,42)
    if ents<32 or n>128 or ph+ents*n>len(data):raise ValueError("program header")
    matches=[]
    for i in range(n):
        t,o,v,_,f,m,fl,_=struct.unpack_from(e+"8I",data,ph+i*ents)
        if t==1 and fl&1:
            if o+f>len(data) or f>m:raise ValueError("segment bounds")
            if v<=address and address+length<=v+f:matches.append(o+address-v)
    if len(matches)!=1:raise ValueError("unique executable file range")
    return matches[0]

from functools import lru_cache

@lru_cache(maxsize=8192)
def category(name):
    if not name:return "UNATTRIBUTED"
    # Exact standard libc spellings only; other categories remain lexical.
    n=name.split("@")[0]
    groups={"PROCESS_CREATE":{"fork","vfork","clone","__fork","__libc_fork"},
            "PROCESS_EXIT":{"exit","_exit","_Exit","abort","exit_group"},
            "PROCESS_WAIT":{"wait","waitpid","wait4","waitid"},
            "SESSION":{"setsid","setpgid","getpid","getppid"},
            "SIGNAL":{"signal","sigaction","kill","sigprocmask"},
            "DESCRIPTOR":{"open","open64","close","dup","dup2","dup3","fcntl"},
            "DIRECTORY":{"chdir","chroot","umask"}}
    for k,v in groups.items():
        if n in v:return k
    from native_code_re import role,demangle
    return role(demangle([n])[n])

def read_rows(p,a,n,mips):
    import shutil
    from native_code_re import insns,run
    a=a if mips else a&~1
    if not 0<n<=65536:raise ValueError("function bound")
    offset(p,a,n)
    tool=shutil.which("llvm-objdump") or shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump-17")
    if not tool:raise ValueError("disassembler")
    ir=insns(run([tool,"-d","--no-show-raw-insn","--start-address="+str(a),"--stop-address="+str(a+n),str(p)]))
    if not ir or len({x[0] for x in ir})!=len(ir) or any(not a<=x[0]<a+n for x in ir):raise ValueError("instruction range")
    if mips and [x[0] for x in ir]!=list(range(a,a+n,4)):raise ValueError("MIPS geometry")
    return ir

def describe(p,a,n,mips):
    from native_code_re import SYMLINE,got_targets,target_for,call,conditional
    from abi import metadata
    ir=read_rows(p,a,n,mips)
    byaddr=collections.defaultdict(set)
    for line in metadata(p,"--dyn-syms").splitlines():
        x=SYMLINE.match(line)
        if x and x[4]!="UND" and int(x[2]) and int(x[1],16):
            byaddr[int(x[1],16)&~(0 if mips else 1)].add(x[5].split("@")[0])
    addr={v:next(iter(ns)) for v,ns in byaddr.items() if len(ns)==1}
    got=got_targets(metadata(p,"-A")) if mips else {}
    names=[];methods=[]
    for i,(_,op,_) in enumerate(ir):
        if call(op,mips):
            name,method=target_for(ir,i,mips,got,addr);names.append(name);methods.append(method)
    return {"instructionCount":len(ir),"functionBytes":n,"conditionalBranches":sum(conditional(x[1],mips) for x in ir),
            "callRoleCounts":dict(collections.Counter(category(x) for x in names)),
            "callAttributionCounts":dict(collections.Counter(methods)),"runtimePathVerified":False}

def inspect_plan(root,mesh,mips,plan):
    from abi import metadata,symbols
    from native_code_re import functions,got_targets,target_for,call,demangle
    from loader import Audit,elf_identity
    from census import digest
    facts={"status":"PARTIAL_STATIC","runtimeBindingVerified":False}
    try:
        if not mips:
            a=plan["entry"]&~1
            rows=read_rows(mesh,a,128,False)
            calls=[x[0] for x in rows if call(x[1],False)]
            facts.update(entryInstructionCount=len(rows),staticEntryCallCount=len(calls),
                         entryFirstWordFileBacked=True,entryInstructionMode="THUMB" if plan["entry"]&1 else "ARM")
            if len(calls)==1:
                offset(mesh,calls[0],8);facts["uniqueCallFileBacked"]=True
            facts["status"]="STATIC_ENTRY_OBSERVED";return facts
        a,n=plan["main"];ir=read_rows(mesh,a,n,True)
        indices=[i for i,x in enumerate(ir) if call(x[1],True)]
        i=indices[18];f=functions(metadata(mesh,"--dyn-syms"))
        name,method=target_for(ir,i,True,got_targets(metadata(mesh,"-A")),{v[0]:k for k,v in f.items()})
        facts.update(mainInstructionCount=len(ir),mainCallCount=len(indices),selectedCallOrdinal=19,attribution=method,
                     selectedCallRole=category(name),importedSymbol=bool(name and name in symbols(metadata(mesh,"--dyn-syms"))[0]))
        if not name:return facts
        audit=Audit(root,elf_identity(mesh));closure=audit.closure(mesh)
        facts["closureObjects"]=closure["objects"];facts["closureAllEdgesFound"]=closure["allEdgesFoundInModel"]
        candidates=[]
        for p in audit.cache:
            if p==mesh:continue
            raw=metadata(p,"--dyn-syms")
            if name not in symbols(raw)[2]:continue
            from native_code_re import SYMLINE
            matches=set()
            for line in raw.splitlines():
                x=SYMLINE.match(line)
                if x and x[4]!="UND" and x[5].split("@")[0]==name and int(x[2]) and int(x[1],16):
                    matches.add((int(x[1],16),int(x[2])))
            candidates.extend((p,*x) for x in sorted(matches))
        facts["providerCandidateCount"]=len(candidates)
        if len(candidates)!=1:return facts
        p,v,size=candidates[0];o=offset(p,v,8)
        facts.update(providerCandidateSha256=digest(p),providerFunction=describe(p,v,size,True),status="STATIC_CALLEE_CANDIDATE")
        # Private scratch plan only: never emit file, symbol, offset or bytes.
        plan["calleeCandidate"]={"file":str(p),"offset":o,"symbol":name,"demangled":demangle([name])[name]}
    except Exception as e:facts["errorClass"]=type(e).__name__
    return facts

def guest_lifecycle(raw):
    # QEMU guest trace labels are not assumed to be guest logical PIDs.
    m=re.compile(r"^\s*(\d+)\s+(clone3?|fork|vfork|exit_group|exit|setsid|waitpid|wait4|waitid)\(")
    rows=[];labels=set();births=collections.Counter();exits=collections.Counter()
    for line in raw.splitlines():
        x=m.match(line)
        if not x:continue
        if len(rows)>=4096:raise ValueError("lifecycle trace budget")
        labels.add(x[1]);name=x[2];rows.append(name)
        if name in ("clone","clone3","fork","vfork"):
            k=re.search(r"\)\s*=\s*(-?\d+)\b",line)
            c="UNKNOWN" if not k else "POSITIVE" if int(k[1])>0 else "ZERO" if int(k[1])==0 else "NEGATIVE"
            births[c]+=1
        if name in ("exit","exit_group"):
            k=re.search(r"\((\d+)\)",line)
            c=k[1] if k and k[1] in ("0","1") else "OTHER_OR_UNKNOWN"
            exits[c]+=1
    return {"observedLifecycleSyscalls":dict(collections.Counter(rows)),"traceLabelCount":len(labels),
            "birthReturnClasses":dict(births),"exitRequestClasses":dict(exits),
            "guestIdentityVerified":False,"exitRequestsAreNotDeathWitnesses":True}

def post_observer(q,root,qemu,guest,sink):
    from kernel_witness import snapshot,repeat_facts,namespace_children
    start=time.monotonic();samples=[];rows=[]
    for delay in (0.,.5,1.5,3.):
        while time.monotonic()-start<delay:
            sink.drain();q.poll();time.sleep(.025)
        sink.drain();code=q.poll();s=snapshot(root,qemu,guest,set());samples.append(s)
        rows.append({"milliseconds":round((time.monotonic()-start)*1000),"launcherExitCode":code,
                     "exactTargetProcesses":s[2]["exactProviderProcesses"],
                     "namespaceStateCounts":dict(collections.Counter(v[1] for v in namespace_children().values()))})
    w=repeat_facts(samples)
    return {"timeline":rows,"passiveKernelWitness":w,"debuggerEffectNotExcluded":True,
            "serviceReadyVerified":False}

def augment(directory):
    directory=P(directory)
    source={n:(directory/n).read_bytes() for n in PINS}
    if any(blob(b)!=PINS[n] for n,b in source.items()):raise ValueError("source pin mismatch")
    s=source["debug_startup.py"].decode()
    s=replace(s,"from debug_r110 import qualify","from debug_r110 import qualify\nfrom native_path_r111 import inspect_plan,guest_lifecycle,post_observer")
    s=replace(s,"        plan=plan_for(mesh,idx==0)\n        r.update(prepare_mounts(root))",
              '        plan=plan_for(mesh,idx==0)\n        r["staticRecovery"]=inspect_plan(root,mesh,idx==0,plan)\n        r.update(prepare_mounts(root))')
    s=replace(s,'                r["traceAtByteLimit"]=trace.stat().st_size>=MAX_TRACE',
              '''                r["postObserverWitness"]=post_observer(q,root,QEMU_PATH,guest_name(root,mesh),sink)
                r["guestLifecycle"]=guest_lifecycle(trace.read_bytes()[:MAX_TRACE].decode("utf-8","replace"))
                r["traceAtByteLimit"]=trace.stat().st_size>=MAX_TRACE''')
    g=source["guest_debug_script.py"].decode()
    # Do not retry the compound breakpoint test. Observe separate file-byte and
    # actual single-step facts, including the point at which the trace exits.
    g=replace(g,'''        if type(ec) is int and entry_base<=ec<entry_base+128 and r["entryModeMatchesElfBit"]:
            r["staticEntryCallCandidate"]=True
            if not check_bytes(ec,bias) or not stop_at(thumb_addr(ec+bias)):
                raise ValueError("entry call waypoint not witnessed")
            r["staticEntryCallWaypointObserved"]=True
        else:r["staticEntryCallCandidate"]=False''','''        r["staticEntryCallCandidate"]=type(ec) is int and entry_base<=ec<entry_base+128
        if r["staticEntryCallCandidate"]:
            try:r["staticEntryCallBytesMatched"]=check_bytes(ec,bias)
            except Exception:r["staticEntryCallBytesMatched"]=False
        r["entryStepHistory"]=[]
        save()''')
    g=replace(g,'''            if not entry_base<=loc<entry_base+128:raise ValueError("entry left bounded range")
            asm,n=read_insn();op,args=opof(asm)
            nentry+=1
            r["entryStepsObserved"]=nentry
            r["entryInstructionLength"]=n
            save()
            if iscall(op) and check_bytes(loc,bias):break
            gdb.execute("stepi",to_string=True)''','''            if not entry_base<=loc<entry_base+128:
                r["entryLeftBoundedRange"]=True
                save()
                raise ValueError("entry left bounded range")
            asm,n=read_insn();op,args=opof(asm)
            nentry+=1
            matched=check_bytes(loc,bias)
            r["entryStepsObserved"]=nentry
            r["entryStepHistory"].append({"instructionLength":n,"thumb":bool(reg("cpsr")&32),
                "bytesMatched":matched,"callInstruction":iscall(op),"staticWaypoint":loc==ec})
            if loc==ec:r["staticEntryCallWaypointObserved"]=True
            save()
            if not matched:raise ValueError("entry instruction bytes")
            if iscall(op):break
            gdb.execute("stepi",to_string=True)
            if exited:
                r["entryExitedDuringStep"]=True
                save()
                raise ValueError("exit while stepping entry")''')
    g=replace(g,'''            try:
                gdb.execute("continue",to_string=True)
                if terms and not exited:''','''            try:
                if mips and item.get("ordinal")==19 and op=="jalr":
                    row["calleeCandidateAvailable"]="calleeCandidate" in plan
                    actual=reg("t9")
                    row["runtimeTargetObjectRole"]=object_role(actual)
                    raw=gdb.execute("info symbol "+hex(actual),to_string=True).strip()
                    row["runtimeTargetSymbolRole"]=semantic_name(raw.split(" + ")[0].split(" in section ")[0]) if "No symbol" not in raw else "UNCLASSIFIED"
                    if row["calleeCandidateAvailable"]:
                        c=plan["calleeCandidate"]
                        with open(c["file"],"rb") as f:f.seek(c["offset"]);expected=f.read(8)
                        row["runtimeCalleeBytesMatch"]=len(expected)==8 and bytes(gdb.selected_inferior().read_memory(actual,8))==expected
                        row["runtimeCalleeObjectBasenameMatch"]=os.path.basename(gdb.solib_name(actual) or "")==os.path.basename(c["file"])
                        row["runtimeCalleeSymbolMatch"]=any(raw.startswith(x+" in section ") or raw.startswith(x+" + 0 ") for x in (c["symbol"],c["demangled"]))
                        save()
                        if row["runtimeCalleeBytesMatch"]:
                            row["runtimeCalleeEntryObserved"]=stop_at(actual)
                            save()
                if not exited:gdb.execute("continue",to_string=True)
                if terms and not exited:''')
    compile(s,"debug_startup.py","exec");compile(g,"guest_debug_script.py","exec")
    for n,v in (("debug_startup.py",s),("guest_debug_script.py",g)):
        b=v.encode();(directory/n).write_bytes(b);print("Adapter blob",n,blob(b))
    (directory/"native_path_r111.py").write_bytes(P(__file__).read_bytes())

def domain(target,out,donor):
    from census import TARGETS,extract,digest
    from abi import PINS as pins,metadata
    from loader import index_root,UNIT_PINS
    from native_code_re import functions,demangle
    r={"target":target,"status":"NOT_QUALIFIED","nativeMeshVerified":False,"vendorExecuted":False,"semanticEquivalenceVerified":False}
    try:
        if os.geteuid()==0:raise ValueError("unprivileged required")
        sys.path.insert(0,str(P(donor)/"scripts"))
        from fritz_qemu_user_probe import acquire_exact
        version,url,size,pin,source=TARGETS[target];idx=0 if target=="7590" else 1
        with tempfile.TemporaryDirectory(prefix="domain-static-") as d:
            t=P(d);image=t/"image"
            r["imageIdentity"]=acquire_exact(image,url=url,expected_size=size,expected_sha256=pin)
            choices=[]
            for root in extract(image,t):
                names,_=index_root(root)
                if all(len(names[k])==1 for k in [*pins,*UNIT_PINS]):choices.append((root,names))
            if len(choices)!=1:raise ValueError("cohort root")
            root,names=choices[0]
            if any(digest(names[k][0])!=v[idx] for k,v in pins.items()) or any(digest(names[k][0])!=v for k,v in UNIT_PINS.items()):raise ValueError("pin mismatch")
            rows=[]
            for k in ("libmesh_shared.so.0","libmeshd.so.0"):
                p=names[k][0];fs=functions(metadata(p,"--dyn-syms"))
                selected=[n for n in fs if any(x in n for x in ("StateMachine","IState","LANService"))]
                labels=demangle(selected)
                for n,label in labels.items():
                    kind=None
                    if re.search(r"(?:StateMachine|IState)::(?:on_event|deinit|get_current_state|is_entered|set_entered)\(",label):kind="STATE_LIFECYCLE"
                    if "LANService::" in label and re.search(r"(update|availability)",label,re.I):kind="LAN_UPDATE"
                    if kind is None:continue
                    a,size=fs[n]
                    if len(rows)>=48:raise ValueError("function budget")
                    f={"kind":kind,"component":k,"status":"PARTIAL_STATIC"}
                    try:f.update(describe(p,a,size,idx==0));f["status"]="DISASSEMBLED"
                    except Exception as e:f["errorClass"]=type(e).__name__
                    rows.append(f)
            r["functions"]=rows
            r["stockImageUnchanged"]=digest(image)==pin
            r["selectedComponentsUnchanged"]=all(digest(names[k][0])==v[idx] for k,v in pins.items())
            if not r["stockImageUnchanged"] or not r["selectedComponentsUnchanged"]:raise ValueError("stock drift")
            r["status"]="STATIC_DOMAIN_OBSERVED" if any(x["status"]=="DISASSEMBLED" for x in rows) else "PARTIAL_STATIC"
    except Exception as e:r["errorClass"]=type(e).__name__
    P(out).write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("Domain static receipt:",json.dumps(r,sort_keys=True))
    return 0 if r["status"] in ("STATIC_DOMAIN_OBSERVED","PARTIAL_STATIC") and r.get("stockImageUnchanged") is True and r.get("selectedComponentsUnchanged") is True else 2

def selftest():
    from copy import deepcopy
    f=guest_lifecycle("101 clone(1,2) = 102\n102 exit_group(0)\n101 wait4(102,0) = 102\n999 exit(1)\n101 fork() = -1\n101 clone(1,2)\n")
    assert f["observedLifecycleSyscalls"]=={"clone":2,"exit_group":1,"wait4":1,"exit":1,"fork":1}
    assert f["birthReturnClasses"]=={"POSITIVE":1,"NEGATIVE":1,"UNKNOWN":1}
    assert f["exitRequestClasses"]=={"0":1,"1":1} and f["traceLabelCount"]==3
    assert guest_lifecycle("private payload exit(0)")["observedLifecycleSyscalls"]=={}
    assert not f["guestIdentityVerified"]
    with tempfile.TemporaryDirectory() as d:
        p=P(d)/"elf";b=bytearray(160);b[:6]=b"\x7fELF\x01\x01"
        struct.pack_into("<I",b,28,52);struct.pack_into("<HH",b,42,32,1)
        struct.pack_into("<8I",b,52,1,84,4096,0,76,76,5,4096);p.write_bytes(b)
        assert offset(p,4096,8)==84 and offset(p,4164,8)==152
        for a,n in ((4095,8),(4165,8),(4172,1)):
            try:offset(p,a,n)
            except ValueError:pass
            else:raise AssertionError("range admission")
        b[76:80]=(4).to_bytes(4,"little");p.write_bytes(b)
        try:offset(p,4096,8)
        except ValueError:pass
        else:raise AssertionError("nonexec")
    print("Lifecycle and executable-range controls: 10 groups passed")

def validate(path):
    r=json.loads(P(path).read_text());o=r["observation"];q=o["qualification"]
    assert r["namespaceExitCode"]==0 and r["stockImageUnchanged"] is True and r["selectedComponentsUnchanged"] is True
    assert q["boundaryComplete"] is True and q["nativeMeshVerified"] is False
    assert "staticRecovery" in o and len(o["postObserverWitness"]["timeline"])==4
    assert o["guestLifecycle"]["guestIdentityVerified"] is False
    print("Native-path observation summary:",json.dumps({"target":r["target"],"status":o["status"],"static":o["staticRecovery"],
        "debugger":o["debugger"],"postObserver":o["postObserverWitness"],"guestLifecycle":o["guestLifecycle"],
        "qualification":q},sort_keys=True))

if __name__=="__main__":
    cmd=sys.argv[1]
    if cmd=="domain":sys.exit(domain(*sys.argv[2:]))
    {"selftest":selftest,"augment":augment,"validate":validate}[cmd](*sys.argv[2:])
