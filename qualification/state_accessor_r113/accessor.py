#!/usr/bin/env python3
"""Execute bounded original leaf instructions in disposable emulated memory.

This is not whole-firmware or CRE system-mode qualification. No raw stock
bytes, addresses, symbols or arbitrary trace text leave the workcell.
"""
import collections,json,os,pathlib,re,struct,sys,tempfile
P=pathlib.Path
CODE=0x10000
OBJECT=0x20000
STACK=0x30000
STOP=0x11000
PAGE=4096
MAX_STEPS=32
KINDS=("GET_ENTERED","SET_ENTERED","CURRENT_SLOT")

def elf_slice(p,a,n):
    b=p.read_bytes()
    if b[:5]!=b"\x7fELF\x01" or b[5] not in (1,2):raise ValueError("elf32")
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
    if len(matches)!=1 or not 0<n<=32:raise ValueError("bounded unique executable slice")
    return b[matches[0]:matches[0]+n],machine,e

def symbols(p):
    from abi import metadata
    from native_code_re import SYMLINE,demangle
    found=[]
    for l in metadata(p,"--dyn-syms").splitlines():
        m=SYMLINE.match(l)
        if not m or m[4]=="UND" or not int(m[2]) or not int(m[1],16):continue
        n=m[5].split("@")[0]
        if "IState" in n or "StateMachine" in n:found.append((n,int(m[1],16),int(m[2])))
    names=demangle(n for n,_,_ in found)
    groups=collections.defaultdict(set)
    for n,a,size in found:
        d=names[n]
        if re.search(r"(?:^|::)IState::is_entered\(\)(?: const)?$",d):kind="GET_ENTERED"
        elif re.search(r"(?:^|::)IState::set_entered\(bool\)$",d):kind="SET_ENTERED"
        elif re.search(r"(?:^|::)StateMachine::get_current_state\(\)(?: const)?$",d):kind="CURRENT_SLOT"
        else:continue
        groups[kind].add((a,size))
    return groups

def engine(machine,endian,thumb):
    from unicorn import Uc,UC_ARCH_ARM,UC_ARCH_MIPS,UC_MODE_ARM,UC_MODE_THUMB,UC_MODE_MIPS32,UC_MODE_LITTLE_ENDIAN,UC_MODE_BIG_ENDIAN
    mode=UC_MODE_LITTLE_ENDIAN if endian=="<" else UC_MODE_BIG_ENDIAN
    if machine==8:
        from unicorn.mips_const import UC_MIPS_REG_A0,UC_MIPS_REG_A1,UC_MIPS_REG_V0,UC_MIPS_REG_SP,UC_MIPS_REG_RA,UC_MIPS_REG_PC,UC_MIPS_REG_S0,UC_MIPS_REG_S1
        return Uc(UC_ARCH_MIPS,UC_MODE_MIPS32|mode),(UC_MIPS_REG_A0,UC_MIPS_REG_A1,UC_MIPS_REG_V0,UC_MIPS_REG_SP,UC_MIPS_REG_RA,UC_MIPS_REG_PC,UC_MIPS_REG_S0,UC_MIPS_REG_S1)
    if machine==40:
        from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_R4,UC_ARM_REG_R5
        return Uc(UC_ARCH_ARM,(UC_MODE_THUMB if thumb else UC_MODE_ARM)|mode),(UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R0,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC,UC_ARM_REG_R4,UC_ARM_REG_R5)
    raise ValueError("architecture")

def trial(kind,code,machine,endian,thumb,seed,pos,value):
    from unicorn import UC_PROT_ALL,UC_PROT_READ,UC_PROT_EXEC,UC_PROT_WRITE,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
    u,regs=engine(machine,endian,thumb)
    a0,a1,ret,sp,lr,pc,s0,s1=regs
    u.mem_map(CODE,PAGE,UC_PROT_ALL);u.mem_write(CODE,code);u.mem_protect(CODE,PAGE,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(OBJECT,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    u.mem_map(STACK,PAGE,UC_PROT_READ|UC_PROT_WRITE)
    original=bytearray((i*37+seed)&255 for i in range(PAGE))
    # Source-bound 32-bit layout hypothesis from prior original-code review:
    # IState entered bool at +8; StateMachine owned current-state slot at +4.
    original[pos+8]=value if kind!="SET_ENTERED" else 1-value
    expected=bytearray(original)
    if kind=="SET_ENTERED":expected[pos+8]=value
    u.mem_write(OBJECT,bytes(original))
    stack=bytes([0xa5])*PAGE;u.mem_write(STACK,stack)
    ptr=OBJECT+pos
    for r,v in ((a0,ptr),(a1,value),(sp,STACK+PAGE//2),(lr,STOP|int(thumb)),(s0,0x13572468),(s1,0x24681357)):
        u.reg_write(r,v)
    count=[0];reads=[];writes=[];violations=[]
    def on_code(uc,a,n,data):
        if not CODE<=a and a+n<=CODE+len(code):
            violations.append("code");uc.emu_stop();return
        if a<CODE or a+n>CODE+len(code):
            violations.append("code");uc.emu_stop();return
        count[0]+=1
    def on_read(uc,access,a,n,v,data):
        reads.append((a,n))
        if not OBJECT<=a or a+n>OBJECT+PAGE:
            violations.append("read");uc.emu_stop()
    def on_write(uc,access,a,n,v,data):
        writes.append((a,n))
        if kind!="SET_ENTERED" or (a,n)!=(ptr+8,1):
            violations.append("write");uc.emu_stop()
    u.hook_add(UC_HOOK_CODE,on_code)
    u.hook_add(UC_HOOK_MEM_READ,on_read)
    u.hook_add(UC_HOOK_MEM_WRITE,on_write)
    u.emu_start(CODE|int(thumb),STOP,count=MAX_STEPS)
    expected_reads=[(ptr+8,1)] if kind=="GET_ENTERED" else []
    expected_writes=[(ptr+8,1)] if kind=="SET_ENTERED" else []
    expected_ret=value if kind=="GET_ENTERED" else ptr+4 if kind=="CURRENT_SLOT" else None
    tests={
        "returned_to_sentinel":(u.reg_read(pc)&~1)==STOP,
        "bounded_instruction_fetch":0<count[0]<=MAX_STEPS and not violations,
        "full_object_oracle":bytes(u.mem_read(OBJECT,PAGE))==bytes(expected),
        "memory_read_oracle":reads==expected_reads,
        "memory_write_oracle":writes==expected_writes,
        "return_value_oracle":expected_ret is None or u.reg_read(ret)==expected_ret,
        "stack_unchanged":bytes(u.mem_read(STACK,PAGE))==stack and u.reg_read(sp)==STACK+PAGE//2,
        "callee_saved_witness":u.reg_read(s0)==0x13572468 and u.reg_read(s1)==0x24681357,
        "code_unchanged":bytes(u.mem_read(CODE,len(code)))==code,
    }
    return {"passed":all(tests.values()),"checks":tests,"instructions":count[0]}

def execute(p):
    groups=symbols(p);rows=[]
    for kind in KINDS:
        candidates=groups.get(kind,set());r={"kind":kind,"candidateCount":len(candidates),"status":"PARTIAL"}
        if len(candidates)==1:
            a,n=next(iter(candidates));thumb=bool(a&1)
            try:
                code,m,e=elf_slice(p,a&~1,n)
                if m==8 and (thumb or n%4):raise ValueError("MIPS geometry")
                results=[trial(kind,code,m,e,thumb,seed,pos,v) for seed in (17,113) for pos in (64,132,260) for v in (0,1)]
                r.update(functionBytes=n,instructionMode="MIPS" if m==8 else "THUMB" if thumb else "ARM",
                         cases=len(results),passed=sum(x["passed"] for x in results),
                         checksFailed={k:sum(not x["checks"][k] for x in results) for k in results[0]["checks"]},
                         instructionCounts=sorted({x["instructions"] for x in results}),
                         status="EXECUTED_PASSED" if all(x["passed"] for x in results) else "EXECUTED_MISMATCH")
            except Exception as e:r["errorClass"]=type(e).__name__
        rows.append(r)
    return rows

def selftest():
    # Independently authored ARM fixture getter, setter and current-slot leaf.
    # These bytes are NOT vendor code. Exact oracles must also refuse a wrong field.
    cases=[("GET_ENTERED",bytes.fromhex("0800d0e51eff2fe1")),("SET_ENTERED",bytes.fromhex("0810c0e51eff2fe1")),
           ("CURRENT_SLOT",bytes.fromhex("040080e21eff2fe1"))]
    for k,b in cases:
        for v in (0,1):assert trial(k,b,40,"<",False,17,64,v)["passed"]
    assert not trial("GET_ENTERED",bytes.fromhex("0900d0e51eff2fe1"),40,"<",False,17,64,1)["passed"]
    assert not trial("SET_ENTERED",bytes.fromhex("0910c0e51eff2fe1"),40,"<",False,17,64,1)["passed"]
    assert not trial("CURRENT_SLOT",bytes.fromhex("080080e21eff2fe1"),40,"<",False,17,64,1)["passed"]
    # Independently authored MIPS big/little endian leaf fixtures, delay slot included.
    for e in ("<",">"):
        for k,words in (("GET_ENTERED",(0x03e00008,0x90820008)),("SET_ENTERED",(0x03e00008,0xa0850008)),("CURRENT_SLOT",(0x03e00008,0x24820004))):
            for v in (0,1):assert trial(k,struct.pack(e+"II",*words),8,e,False,113,132,v)["passed"]
    print("Independent accessor oracle controls: 21 passed")

def main(target,out,donor):
    from census import TARGETS,extract,digest
    from abi import PINS
    from loader import index_root,UNIT_PINS
    import unicorn
    r={"target":target,"status":"NOT_QUALIFIED","engine":"UNICORN_BOUNDED_ORIGINAL_LEAF","engineVersion":unicorn.__version__,
       "nativeMeshVerified":False,"serviceReadyVerified":False,"fullCREVerified":False}
    try:
        if os.geteuid()==0:raise ValueError("unprivileged required")
        sys.path.insert(0,str(P(donor)/"scripts"))
        from fritz_qemu_user_probe import acquire_exact
        version,url,size,pin,source=TARGETS[target];idx=0 if target=="7590" else 1
        with tempfile.TemporaryDirectory(prefix="accessor-oracle-") as d:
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
            r["functions"]=execute(p)
            r["stockImageUnchanged"]=digest(image)==pin
            r["selectedComponentsUnchanged"]=all(digest(names[k][0])==v[idx] for k,v in PINS.items())
            if not r["stockImageUnchanged"] or not r["selectedComponentsUnchanged"]:raise ValueError("drift")
            r["status"]="OBSERVED_ACCESSORS" if any(x["status"].startswith("EXECUTED") for x in r["functions"]) else "PARTIAL"
    except Exception as e:r["errorClass"]=type(e).__name__
    P(out).write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("Accessor receipt:",json.dumps(r,sort_keys=True))
    return 0 if r.get("stockImageUnchanged") is True and r.get("selectedComponentsUnchanged") is True and "functions" in r else 2

if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:selftest()
    else:sys.exit(main(*sys.argv[1:]))
