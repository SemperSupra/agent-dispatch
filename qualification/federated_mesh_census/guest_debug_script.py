"""Executed inside GDB. Read-only register/PC observation; no value writes."""
import gdb,json,os,re,collections
plan=json.load(open(os.environ["CRE_DEBUG_PLAN"]))
out=os.environ["CRE_DEBUG_RECEIPT"]
mips=plan["mips"];mask=0xffffffff
r={"status":"NOT_QUALIFIED","mainEntryObserved":False,"actualMainIdentityVerified":False,
   "runtimePathVerified":False,"stockCodeWitness":False,"serviceReadyVerified":False}
exited=[]
def onexit(event):
    exited.append(getattr(event,"exit_code",None))
gdb.events.exited.connect(onexit)
def save():
    with open(out,"w") as f:json.dump(r,f,sort_keys=True)
def pc():return int(gdb.selected_frame().read_register("pc"))&mask
def reg(name):return int(gdb.selected_frame().read_register(name))&mask
def coarse(x):return str(x) if x in (0,1) else "-1" if x==mask else "OTHER"
def stop_at(a):
    if (pc()&~1)==(a&~1):return True
    b=gdb.Breakpoint("*"+hex(a),temporary=True,internal=True)
    try:gdb.execute("continue",to_string=True)
    finally:
        if b.is_valid():b.delete()
    return not exited and (pc()&~1)==(a&~1)
def thumb_addr(a):return a|1 if not mips and reg("cpsr")&32 else a
def read_insn():
    ins=gdb.selected_frame().architecture().disassemble(pc(),count=1)[0]
    return ins["asm"].strip(),int(ins["length"])
def opof(asm):
    a=asm.split(None,1);return a[0].lower().split(".")[0],a[1].strip() if len(a)>1 else ""
def iscall(op):
    return op in ("jal","jalr","bal","jalx") if mips else op in ("bl","blx")
def isret(op,args):
    return op=="jr" and args.strip().replace("$","") in ("ra","31") if mips else (op=="bx" and args.strip()=="lr") or (op=="pop" and re.search(r"\bpc\b",args)) or (op.startswith("ldm") and re.search(r"\bpc\b",args))
def in_exec(a):
    return any(s<=a<e for s,e in plan["executableRanges"])
def semantic_name(name):
    if not name:return "UNCLASSIFIED"
    s=name.lower()
    if re.search(r"(^|[^a-z0-9_])(?:_exit|exit|_exit_group|abort|quick_exit|_Exit)(?:@|$|\W)",s):return "STANDARD_TERMINATION"
    if "fatal" in s or "panic" in s:return "FATAL_DIAGNOSTIC"
    if "assert" in s:return "ASSERTION"
    if "log" in s:return "LOGGING"
    if "daemon" in s:return "DAEMON_LIFECYCLE"
    if "init" in s:return "INITIALIZATION"
    if "config" in s:return "CONFIGURATION"
    if "mesh" in s:return "MESH_DOMAIN"
    if "ipc" in s:return "IPC"
    if "exit" in s:return "OTHER_TERMINATION_RELATED"
    return "OTHER_SYMBOL"
def object_role(a):
    try:name=gdb.solib_name(a)
    except gdb.error:name=None
    if not name:return "EXECUTABLE_OR_UNKNOWN"
    name=os.path.basename(name)
    if re.fullmatch(r"libc(?:-[0-9.]+)?\.so(?:\.[0-9.]+)?",name):return "C_RUNTIME"
    for prefix,label in (("libmesh_shared","MESH_SHARED"),("libmeshd","MESH_CORE"),("libavmuspmesh","MESH_TOPOLOGY"),("libstdc++","CXX_RUNTIME"),("libavm","AVM_LIBRARY")):
        if name.startswith(prefix):return label
    return "OTHER_LIBRARY"
def stack_facts():
    out=[];frame=gdb.newest_frame()
    for _ in range(12):
        if frame is None:break
        try:out.append({"symbolRole":semantic_name(frame.name()),"objectRole":object_role(frame.pc())})
        except gdb.error:break
        try:frame=frame.older()
        except gdb.error:break
    return out
def termination_breaks():
    out=[]
    for name in ("exit","_exit","_Exit","abort","quick_exit"):
        try:
            # Resolve exact standard symbol first; never leave pending breaks.
            sym=gdb.lookup_global_symbol(name)
            if sym is None:continue
            val=sym.value();a=int(val.address if val.address is not None else val)&mask
            if not a:continue
            b=gdb.Breakpoint("*"+hex(a),temporary=False,internal=True)
            out.append((b,name,a&~1))
        except (gdb.error,TypeError,ValueError):continue
    return out
def check_bytes(static,bias,n=8):
    for v,offset,sz in plan["fileRanges"]:
        if v<=static and static+n<=v+sz:
            with open(plan["file"],"rb") as f:f.seek(offset+static-v);expected=f.read(n)
            return bytes(gdb.selected_inferior().read_memory(static+bias,n))==expected
    return False
try:
    r["stage"]="LOAD_BIAS"
    raw=gdb.execute("info auxv",to_string=True)
    match=re.search(r"(?m)^\s*\d+\s+AT_ENTRY\b.*?(0x[0-9a-fA-F]+)\s*$",raw)
    if match:
        bias=(int(match[1],16)&~1)-(plan["entry"]&~1)
        r["loadBiasSource"]="GUEST_AUXV"
    elif plan["elfType"]==2:
        bias=0;r["loadBiasSource"]="FIXED_ET_EXEC_WITH_BYTE_CHECK"
    else:raise ValueError("load bias unavailable")
    if bias<0 or bias%4096 or not check_bytes(plan["entry"]&~1,bias):raise ValueError("entry bytes not matched")
    r["stockCodeWitness"]=True
    r["stage"]="MAIN_IDENTITY"
    if plan["main"] is not None:
        start,size=plan["main"];start &= ~1
        if not check_bytes(start,bias):raise ValueError("main bytes not matched")
        limit=start+size
        if not stop_at(start+bias):raise ValueError("main not entered")
        r["actualMainIdentityVerified"]=True
        r["entryKind"]="SYMBOL_BOUND_MAIN"
    else:
        r["stage"]="ARM_ENTRY"
        entry=plan["entry"]+bias
        # Use the stock entrypoint's own instruction-state bit, not the
        # dynamic loader's current CPSR. Observe the actual entry first.
        if not stop_at(entry):raise ValueError("entry not observed")
        r["entryInstructionObserved"]=True
        r["stage"]="ARM_ENTRY_CALL"
        entry_base=(plan["entry"]&~1)
        nentry=0
        while nentry<64 and not exited:
            loc=(pc()&~1)-bias
            if not entry_base<=loc<entry_base+128:raise ValueError("entry left bounded range")
            asm,_=read_insn();op,args=opof(asm)
            nentry+=1
            if iscall(op):break
            gdb.execute("stepi",to_string=True)
        else:raise ValueError("entry call not observed")
        r["entryStepsObserved"]=nentry
        r["entryCallObserved"]=True
        r["stage"]="ARM_CANDIDATE_POINTER"
        value=reg("r0");start=(value&~1)-bias
        candidates={}
        for name in ("r0","r1","r2","r3"):
            a=(reg(name)&~1)-bias
            candidates[name]=bool(in_exec(a) and check_bytes(a,bias))
        r["entryArgumentExecutableByteMatches"]=candidates
        if not candidates["r0"]:raise ValueError("candidate pointer not executable")
        r["candidateMainPointerVerified"]=True
        r["stage"]="ARM_CANDIDATE_ENTRY"
        if not stop_at(value):raise ValueError("candidate not entered")
        limit=min(start+32768,next(e for s,e in plan["executableRanges"] if s<=start<e))
        r["entryKind"]="ENTRY_ARGUMENT_FUNCTION_CANDIDATE"
    r["mainEntryObserved"]=True;r["stage"]="OBSERVE_PATH";save()
    calls=[];visited=set();steps=0;returns=collections.Counter();reason="STEP_BUDGET"
    sites={str(x["address"]):x for x in plan.get("mainSites",[])}
    while steps<1000 and not exited:
        a=pc();static=(a&~1)-bias
        if not start<=static<limit:reason="LEFT_BOUNDED_RANGE";break
        asm,n=read_insn();op,args=opof(asm)
        visited.add(static);steps+=1
        if isret(op,args):
            r["returnInstructionObserved"]=True
            r["returnRegisterBeforeInstruction"]=coarse(reg("v0" if mips else "r0"))
            # Do not change PC or return register. Let original code retire.
            gdb.execute("continue",to_string=True)
            reason="ORIGINAL_RETURN_SITE";break
        if iscall(op):
            item=sites.get(str(static),{})
            row={"ordinal":item.get("ordinal"),"role":item.get("role","UNCLASSIFIED"),
                 "attribution":item.get("attribution","UNCLASSIFIED"),"returned":False}
            calls.append(row)
            after=a+(8 if mips else n)
            b=gdb.Breakpoint("*"+hex(thumb_addr(after)),temporary=True,internal=True)
            terms=termination_breaks() if mips and item.get("ordinal")==12 else []
            if mips and item.get("ordinal") in (9,12):
                # For this known jalr site, read the live call target;
                # no register write or forced return.
                if op=="jalr":
                    try:
                        actual=reg("t9")
                        row["runtimeTargetObjectRole"]=object_role(actual)
                        raw=gdb.execute("info symbol "+hex(actual),to_string=True).strip()
                        row["runtimeTargetSymbolRole"]=semantic_name(raw.split(" + ")[0].split(" in section ")[0]) if "No symbol" not in raw else "UNCLASSIFIED"
                    except gdb.error:row["runtimeTargetSymbolRole"]="UNCLASSIFIED"
            try:
                gdb.execute("continue",to_string=True)
                if terms and not exited:
                    hit=next(((name,addr) for _,name,addr in terms if (pc()&~1)==addr),None)
                    if hit:
                        r["terminationWitness"]={"standardFunction":hit[0],"argumentClass":coarse(reg("a0")),
                            "objectRole":object_role(pc()),"stack":stack_facts(),"beforeOriginalTermination":True}
                        for bp,_,_ in terms:
                            if bp.is_valid():bp.delete()
                        terms=[]
                        gdb.execute("continue",to_string=True)
            finally:
                if b.is_valid():b.delete()
                for bp,_,_ in terms:
                    if bp.is_valid():bp.delete()
            if exited:
                reason="EXIT_DURING_OBSERVED_CALL";break
            if (pc()&~1)!=(after&~1):
                reason="UNEXPECTED_CALL_STOP";break
            row["returned"]=True
            row["returnRegisterClass"]=coarse(reg("v0" if mips else "r0"))
            returns[row["returnRegisterClass"]]+=1
        else:
            gdb.execute("stepi",to_string=True)
            if exited:reason="EXIT_DURING_STEP";break
        if steps%20==0:
            r.update(stepsObserved=steps,uniqueInstructionLocations=len(visited),calls=calls)
            save()
    r["stage"]="COMPLETE_OBSERVATION"
    r.update(stepsObserved=steps,uniqueInstructionLocations=len(visited),calls=calls,
             returnedCallClasses=dict(returns),stopReason=reason,
             processExitObserved=bool(exited),observedExitCode=exited[-1] if exited else None)
    if exited and r["mainEntryObserved"]:
        r["status"]="OBSERVED_STARTUP_PATH";r["runtimePathVerified"]=True
    else:r["status"]="PARTIAL_STARTUP_PATH"
except BaseException as e:
    r.update(errorClass=type(e).__name__)
finally:save()
