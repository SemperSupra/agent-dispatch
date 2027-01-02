#!/usr/bin/env python3
"""Bounded original function, null-state idempotence; no external calls or effects."""
import collections, json, os, pathlib, re, struct, sys, tempfile
P=pathlib.Path
CODE=0x10000
STOP=0x11000
OBJ=0x20000
STACK=0x30000
PAGE=4096
MAX_STEPS=256

def extract_code(p,a,n):
    b=p.read_bytes()
    if b[:5]!=b"\x7fELF\x01" or b[5] not in (1,2):raise ValueError("ELF32")
    e="<" if b[5]==1 else ">"
    machine=struct.unpack_from(e+"H",b,18)[0]
    off=struct.unpack_from(e+"I",b,28)[0];ent,num=struct.unpack_from(e+"HH",b,42)
    if ent<32 or num>128 or off+ent*num>len(b):raise ValueError("headers")
    matches=[]
    for i in range(num):
        t,f,v,_,sz,ms,flags,_=struct.unpack_from(e+"8I",b,off+ent*i)
        if t==1 and flags&1:
            if sz>ms or f+sz>len(b):raise ValueError("segment")
            if v<=a and a+n<=v+sz:matches.append(f+a-v)
    if len(matches)!=1 or not 0<n<=1024:raise ValueError("bounded executable range")
    return b[matches[0]:matches[0]+n],machine,e

def select(p):
    from abi import metadata
    from native_code_re import SYMLINE,demangle
    rows=[]
    for line in metadata(p,"--dyn-syms").splitlines():
        m=SYMLINE.match(line)
        if m and m[4]!="UND" and int(m[2]) and int(m[1],16) and "StateMachine" in m[5]:
            rows.append((m[5].split("@")[0],int(m[1],16),int(m[2])))
    labels=demangle(n for n,_,_ in rows)
    return {(a,n) for s,a,n in rows if re.search(r"(?:^|::)StateMachine::deinit\(\)$",labels[s])}

def cpu(machine,e,thumb):
    from unicorn import Uc,UC_ARCH_ARM,UC_ARCH_MIPS,UC_MODE_ARM,UC_MODE_THUMB,UC_MODE_MIPS32,UC_MODE_LITTLE_ENDIAN,UC_MODE_BIG_ENDIAN
    mode=UC_MODE_LITTLE_ENDIAN if e=="<" else UC_MODE_BIG_ENDIAN
    if machine==8:
        import unicorn.mips_const as c
        u=Uc(UC_ARCH_MIPS,UC_MODE_MIPS32|mode)
        saved=[getattr(c,"UC_MIPS_REG_S"+str(i)) for i in range(8)]+[c.UC_MIPS_REG_FP]
        return u,c.UC_MIPS_REG_A0,c.UC_MIPS_REG_SP,c.UC_MIPS_REG_RA,c.UC_MIPS_REG_PC,saved,c.UC_MIPS_REG_T9
    if machine==40:
        import unicorn.arm_const as c
        u=Uc(UC_ARCH_ARM,(UC_MODE_THUMB if thumb else UC_MODE_ARM)|mode)
        saved=[getattr(c,"UC_ARM_REG_R"+str(i)) for i in range(4,12)]
        return u,c.UC_ARM_REG_R0,c.UC_ARM_REG_SP,c.UC_ARM_REG_LR,c.UC_ARM_REG_PC,saved,None
    raise ValueError("architecture")

def cell(code,machine,e,thumb,seed,pos,nonnull=False,repeat=2):
    from unicorn import UC_PROT_ALL,UC_PROT_READ,UC_PROT_EXEC,UC_PROT_WRITE,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_HOOK_MEM_INVALID,UcError
    u,a0,sp,lr,pc,saved,t9=cpu(machine,e,thumb)
    u.mem_map(CODE,PAGE,UC_PROT_ALL);u.mem_write(CODE,code);u.mem_protect(CODE,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(OBJ,PAGE,UC_PROT_ALL)
    u.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    original=bytearray((i*37+seed)&255 for i in range(PAGE))
    struct.pack_into(e+"I",original,pos+4,0x50000 if nonnull else 0)
    u.mem_write(OBJ,bytes(original));u.mem_protect(OBJ,PAGE,UC_PROT_READ)
    u.mem_write(STACK,bytes([seed])*PAGE)
    ptr=OBJ+pos;top=STACK+PAGE//2
    state={"reads":[],"stackReads":0,"stackWrites":0,"steps":0,"denials":[]}
    def deny(reason):state["denials"].append(reason);u.emu_stop()
    def codehook(uc,a,n,d):
        if not (CODE<=a and a+n<=CODE+len(code)):deny("OUTSIDE_FUNCTION_FETCH")
        else:state["steps"]+=1
    def readhook(uc,access,a,n,v,d):
        if ptr+4<=a and a+n<=ptr+8:state["reads"].append((a-ptr,n))
        elif top-512<=a and a+n<=top:state["stackReads"]+=1
        else:deny("UNADMITTED_READ")
    def writehook(uc,access,a,n,v,d):
        if top-512<=a and a+n<=top:state["stackWrites"]+=1
        else:deny("UNADMITTED_WRITE")
    def invalid(uc,access,a,n,v,d):
        state["denials"].append("UNMAPPED_OR_PROTECTED_ACCESS")
        return False
    u.hook_add(UC_HOOK_CODE,codehook)
    u.hook_add(UC_HOOK_MEM_READ,readhook)
    u.hook_add(UC_HOOK_MEM_WRITE,writehook)
    u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    results=[]
    for _ in range(repeat):
        for k in state:state[k]=[] if k in ("reads","denials") else 0
        regs=[(a0,ptr),(sp,top),(lr,STOP|int(thumb))]+[(r,0x13572468+i*0x10203) for i,r in enumerate(saved)]
        if t9 is not None:regs.append((t9,CODE))
        for r,v in regs:u.reg_write(r,v)
        error=False
        try:u.emu_start(CODE|int(thumb),STOP,count=MAX_STEPS)
        except UcError:error=True
        object_ok=bytes(u.mem_read(OBJ,PAGE))==bytes(original)
        check={"sentinelReturn":(u.reg_read(pc)&~1)==STOP,"boundedFetch":0<state["steps"]<=MAX_STEPS and not error and not state["denials"],
               "objectUnchanged":object_ok,"slotRead":(4,4) in state["reads"],
               "stackRestored":u.reg_read(sp)==top,
               "calleeSavedRestored":all(u.reg_read(r)==0x13572468+i*0x10203 for i,r in enumerate(saved)),
               "codeUnchanged":bytes(u.mem_read(CODE,len(code)))==code}
        results.append({"pass":all(check.values()),"checks":check,"instructions":state["steps"],"slotReads":len(state["reads"]),
                        "stackReads":state["stackReads"],"stackWrites":state["stackWrites"],"denials":sorted(set(state["denials"])),"emulatorError":error})
    return results

def controls():
    # Independently authored ARM and MIPS fixture code. No vendor bytes.
    arm=struct.pack("<4I",0xe5902004,0xe3520000,0x15922000,0xe12fff1e)
    for e in ("<",">"):
        mips=struct.pack(e+"6I",0x8c880004,0x11000002,0,0x8d090000,0x03e00008,0)
        assert all(x["pass"] for x in cell(mips,8,e,False,17,64))
        assert not cell(mips,8,e,False,17,64,True,1)[0]["pass"]
    assert all(x["pass"] for x in cell(arm,40,"<",False,17,64))
    assert not cell(arm,40,"<",False,17,64,True,1)[0]["pass"]
    wrong=struct.pack("<2I",0xe5800004,0xe12fff1e)
    x=cell(wrong,40,"<",False,17,64,False,1)[0]
    assert not x["pass"] and x["checks"]["objectUnchanged"]
    print("Null lifecycle fixture controls: 10 passed")

def observe(p):
    candidates=select(p)
    r={"candidateCount":len(candidates),"status":"PARTIAL"}
    if len(candidates)!=1:return r
    a,n=next(iter(candidates));thumb=bool(a&1)
    code,m,e=extract_code(p,a&~1,n)
    if m==8 and (thumb or n%4):raise ValueError("MIPS geometry")
    positive=[];negative=[]
    for seed in (17,113):
        for pos in (64,132,260):
            positive.extend(cell(code,m,e,thumb,seed,pos))
            negative.extend(cell(code,m,e,thumb,seed,pos,True,1))
    r.update(functionBytes=n,instructionMode="MIPS" if m==8 else "THUMB" if thumb else "ARM",
             nullCalls=len(positive),nullPassed=sum(x["pass"] for x in positive),
             nullInstructionCounts=sorted({x["instructions"] for x in positive}),
             nullCheckFailures={k:sum(not x["checks"][k] for x in positive) for k in positive[0]["checks"]},
             nullDenialClasses=dict(collections.Counter(d for x in positive for d in x["denials"])),
             nonnullPoisonControls=len(negative),nonnullSentinelReturns=sum(x["checks"]["sentinelReturn"] for x in negative),
             nonnullDenied=sum(bool(x["denials"] or x["emulatorError"]) for x in negative),
             nonnullObjectUnchanged=all(x["checks"]["objectUnchanged"] for x in negative),
             nonnullDenialClasses=dict(collections.Counter(d for x in negative for d in x["denials"])),
             status="NULL_LIFECYCLE_EXECUTED_PASSED" if all(x["pass"] for x in positive) else "NULL_LIFECYCLE_PARTIAL",
             syntheticObjectOnly=True,nonnullLifecycleQualified=False)
    return r

def main(target,out,donor):
    from census import TARGETS,extract,digest
    from abi import PINS
    from loader import index_root,UNIT_PINS
    import unicorn
    r={"target":target,"status":"NOT_QUALIFIED","engineVersion":unicorn.__version__,
       "nativeMeshVerified":False,"serviceReadyVerified":False,"fullCREVerified":False}
    try:
        if os.geteuid()==0:raise ValueError("unprivileged required")
        sys.path.insert(0,str(P(donor)/"scripts"))
        from fritz_qemu_user_probe import acquire_exact
        version,url,size,pin,source=TARGETS[target];idx=0 if target=="7590" else 1
        with tempfile.TemporaryDirectory(prefix="null-lifecycle-") as d:
            t=P(d);image=t/"image"
            r["imageIdentity"]=acquire_exact(image,url=url,expected_size=size,expected_sha256=pin)
            choices=[]
            for root in extract(image,t):
                names,_=index_root(root)
                if all(len(names[k])==1 for k in [*PINS,*UNIT_PINS]):choices.append(names)
            if len(choices)!=1:raise ValueError("root cardinality")
            names=choices[0]
            if any(digest(names[k][0])!=v[idx] for k,v in PINS.items()) or any(digest(names[k][0])!=v for k,v in UNIT_PINS.items()):raise ValueError("pin mismatch")
            p=names["libmesh_shared.so.0"][0];r["componentSha256"]=digest(p)
            r["observation"]=observe(p)
            r["stockImageUnchanged"]=digest(image)==pin
            r["selectedComponentsUnchanged"]=all(digest(names[k][0])==v[idx] for k,v in PINS.items())
            if not r["stockImageUnchanged"] or not r["selectedComponentsUnchanged"]:raise ValueError("drift")
            r["status"]=r["observation"]["status"]
    except Exception as e:r["errorClass"]=type(e).__name__
    P(out).write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("Null lifecycle receipt:",json.dumps(r,sort_keys=True))
    return 0 if r.get("stockImageUnchanged") is True and r.get("selectedComponentsUnchanged") is True and "observation" in r else 2

if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:controls()
    else:sys.exit(main(*sys.argv[1:]))
