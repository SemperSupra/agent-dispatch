#!/usr/bin/env python3
"""Instruction-level stock ELF reverse-engineering screen.

Disassemble exact symbol ranges; recover conservative local call attribution and
return-value/branch patterns. Raw names, addresses, bytes and disassembly stay
in disposable memory. No protocol, trust, runtime branch or full CFG claim.
"""
import collections,json,os,pathlib,re,shutil,struct,subprocess,sys,tempfile,unittest
from census import TARGETS,extract,digest
from loader import index_root,UNIT_PINS,elf_identity
from abi import PINS,metadata,symbols
P=pathlib.Path
MAX_FUNCTION_BYTES=65536
MAX_TEXT=8*1024*1024
MAX_FUNCTIONS=40
SYMLINE=re.compile(r"^\s*\d+:\s+([0-9a-fA-F]+)\s+(\d+)\s+(FUNC|IFUNC)\s+\S+\s+\S+\s+(\S+)\s+(\S+)")
INSN=re.compile(r"^\s*([0-9a-fA-F]+):\s+([a-zA-Z][a-zA-Z0-9_.]*)\s*(.*?)\s*$")
CALLS_MIPS={"jal","jalr","bal","jalx"}
ARM_CONDS={"eq","ne","cs","hs","cc","lo","mi","pl","vs","vc","hi","ls","ge","lt","gt","le"}
MIPS_CONDS={"beq","bne","beqz","bnez","bgez","bgtz","blez","bltz","beql","bnel","bgezl","bgtzl","blezl","bltzl","bc1t","bc1f"}
def run(argv,timeout=45):
    p=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=True)
    if len(p.stdout)>MAX_TEXT:raise ValueError("tool output bound")
    return p.stdout.decode("utf-8","replace")
def functions(text):
    out={}
    for l in text.splitlines():
        m=SYMLINE.match(l)
        if not m or m[4]=="UND":continue
        name=m[5].split("@")[0];value=int(m[1],16);size=int(m[2])
        if size and value:
            row=(value,size)
            if name in out and out[name]!=row:raise ValueError("ambiguous function symbol")
            out[name]=row
    return out
def got_targets(text):
    out={};active=False
    for line in text.splitlines():
        if "Global entries:" in line:active=True;continue
        if not active:continue
        m=re.match(r"^\s*[0-9a-fA-F]+\s+(-?\d+)\(gp\)\s+.+?\s+(\S+)\s*$",line)
        if m:
            offset=int(m[1]);name=m[2].split("@")[0]
            if offset in out and out[offset]!=name:raise ValueError("ambiguous GOT offset")
            out[offset]=name
    return out
def demangle(names):
    names=sorted(set(names));result={}
    for i in range(0,len(names),200):
        batch=names[i:i+200]
        cp=subprocess.run(["c++filt","-n",*batch],capture_output=True,check=True,timeout=20)
        lines=cp.stdout.decode("utf-8","replace").splitlines()
        if len(lines)!=len(batch):raise ValueError("demangle cardinality")
        result.update(zip(batch,lines))
    return result
def role(name):
    if not name:return "UNATTRIBUTED"
    s=name.lower()
    if s in {"exit","_exit","_exit_group","abort","quick_exit"}:return "PROCESS_TERMINATION"
    if "__stack_chk" in s:return "STACK_CHECK"
    if "syslog" in s or "openlog" in s or "closelog" in s or "logging" in s or re.search(r"\blog[_a-z]*\(",s):return "LOGGING"
    if "__libc_start_main" in s:return "PROCESS_ENTRY"
    if "daemon_" in s or "sd_notify" in s or "pidfile" in s or "daemon::" in s:return "DAEMON_LIFECYCLE"
    if "avmipc" in s or "socket" in s or re.search(r"\b(?:bind|connect|sendmsg|recvmsg|listen|accept)\b",s):return "IPC_OR_SOCKET"
    if "pthread" in s or "mutex" in s or "condition_variable" in s or "std::thread" in s:return "CONCURRENCY"
    if "state_machine" in s or "statemachine" in s or "on_event" in s or "current_state" in s:return "STATE_MACHINE"
    if "topology" in s or "neighbor" in s or "neighbour" in s or "full_fetch" in s or "fullfetch" in s:return "TOPOLOGY"
    if "config" in s or "settings" in s or "getenv" in s or "tffs" in s:return "CONFIGURATION"
    if "event" in s or "callback" in s:return "EVENT"
    if "ieee1905" in s or "mesh" in s:return "MESH_DOMAIN"
    if "ioctl" in s or "netlink" in s or "interface" in s:return "DEVICE_OR_INTERFACE"
    if re.search(r"\b(?:open|close|read|write|stat|access|fopen|fclose|readlink|unlink)\b",s):return "FILESYSTEM"
    if re.search(r"\b(?:malloc|calloc|realloc|free|memcpy|memset|memcmp|operator new|operator delete)\b",s):return "MEMORY"
    if "rb_tree" in s or "std::map" in s or "std::vector" in s or "std::list" in s:return "COLLECTION"
    if "throw" in s or "exception" in s or "unwind" in s:return "EXCEPTION"
    return "OTHER_NAMED"
def insns(text):
    out=[]
    for l in text.splitlines():
        m=INSN.match(l)
        if m and not m[2].startswith("."):
            out.append((int(m[1],16),m[2].lower(),m[3]))
    return out
def arm_cond(op):
    op=op.split(".")[0]
    return op in {"cbz","cbnz"} or op.startswith("b") and op[1:] in ARM_CONDS
def call(op,mips):
    if mips:return op in CALLS_MIPS
    op=op.split(".")[0]
    return op in {"bl","blx"} or any(op==b+c for b in ("bl","blx") for c in ARM_CONDS)
def conditional(op,mips):
    return op in MIPS_CONDS if mips else arm_cond(op)
def transfer(op,mips):
    return call(op,mips) or conditional(op,mips) or op.split(".")[0] in ({"j","jr","b"} if mips else {"b","bx","pop"})
def mipsreg(s):
    s=s.strip().replace("$","")
    return {"t9":"25","v0":"2","ra":"31","gp":"28","zero":"0"}.get(s,s)
def argfields(s):return [a.strip() for a in s.split("#",1)[0].split(",")]
def target_for(rows,i,mips,got,addr):
    _,op,args=rows[i]
    annotation=re.search(r"<([^>]+)>",args)
    if annotation:
        name=annotation[1].split("+0x")[0].split("@plt")[0].split("@")[0]
        if name:return name,"DIRECT_ANNOTATION"
    # Direct immediate target resolved only at exact function entry.
    if not (mips and op=="jalr") and not (not mips and op.split(".")[0]=="blx" and re.match(r"r\d+|ip|lr",args)):
        number=re.search(r"\b0x([0-9a-fA-F]+)\b",args)
        if number:
            x=int(number[1],16)
            if x in addr:return addr[x],"DIRECT_SYMBOL"
    if mips and op=="jalr":
        target=mipsreg(args.split(",")[-1].strip()) if args.strip() else "25"
        for _,previous,operand in reversed(rows[max(0,i-8):i]):
            if transfer(previous,True):break
            fields=argfields(operand)
            if not fields or mipsreg(fields[0])!=target:continue
            if previous=="lw" and len(fields)>=2:
                m=re.fullmatch(r"(-?(?:0x[0-9a-fA-F]+|\d+))\((\$?(?:gp|28))\)",fields[1].replace(" ",""))
                if m:
                    value=int(m[1],0)
                    if value in got:return got[value],"LOCAL_GOT_LOAD"
            break
    return None,"UNATTRIBUTED"
def immediate_return(op,args,mips):
    # Only explicit small immediate assignments to the ABI return register.
    if mips:
        f=argfields(args)
        if not f or mipsreg(f[0])!="2":return None
        if op in {"li","addiu","ori"}:
            if len(f)==2:v=f[1]
            elif len(f)==3 and mipsreg(f[1])=="0":v=f[2]
            else:return None
            try:return int(v,0) if int(v,0) in (0,1,-1) else "OTHER_SMALL_OR_LARGE"
            except ValueError:return None
        if op=="move" and len(f)==2 and mipsreg(f[1])=="0":return 0
    else:
        f=[x.strip() for x in args.split(",")]
        if op.split(".")[0] in {"mov","movs","movw"} and len(f)>=2 and f[0]=="r0":
            try:
                v=int(f[1].lstrip("#"),0);return v if v in (0,1,-1) else "OTHER_SMALL_OR_LARGE"
            except ValueError:return None
    return None
def check_after_call(rows,i,mips):
    # Local lexical guard only: MIPS delay slot skipped; ARM explicit CMP/TST
    # or CBZ/CBNZ on r0. Refuse after another transfer or visible overwrite.
    start=i+2 if mips else i+1
    tested=False
    for j in range(start,min(len(rows),start+5)):
        _,op,a=rows[j]
        if conditional(op,mips):
            if mips and any(mipsreg(x)=="2" for x in argfields(a)[:-1]):return True
            if not mips and (tested or op.split(".")[0] in {"cbz","cbnz"} and a.split(",")[0].strip()=="r0"):return True
            return False
        if transfer(op,mips):break
        if not mips:
            fs=a.split(",")
            if op.split(".")[0] in {"cmp","cmn","tst","teq"} and fs[0].strip()=="r0":tested=True;continue
            if fs[0].strip()=="r0":break
        else:
            fs=argfields(a)
            if fs and mipsreg(fs[0])=="2":break
    return False
def analyze_rows(rows,mips,got,addr):
    names={};targets=[]
    for i,(_,op,_) in enumerate(rows):
        if call(op,mips):
            name,method=target_for(rows,i,mips,got,addr)
            targets.append((i,name,method))
    names=demangle(n for _,n,_ in targets if n)
    calls=[];returns=[];cond=0
    for i,(_,op,a) in enumerate(rows):
        cond+=conditional(op,mips)
        is_return=(mips and op=="jr" and mipsreg(a)=="31") or (not mips and ((op.split(".")[0]=="bx" and a.strip()=="lr") or op.split(".")[0]=="pop" and re.search(r"\bpc\b",a)))
        if is_return:
            # MIPS delay slot executes; ARM use immediately preceding assignment only.
            cand=i+1 if mips else i-1
            v=immediate_return(rows[cand][1],rows[cand][2],mips) if 0<=cand<len(rows) else None
            if mips and v is None and i>0:v=immediate_return(rows[i-1][1],rows[i-1][2],mips)
            returns.append("UNKNOWN" if v is None else str(v))
    for i,n,m in targets:
        calls.append({"role":role(names.get(n,n)),"attribution":m,"nearbyReturnGuard":check_after_call(rows,i,mips)})
    return {"instructionCount":len(rows),"conditionalBranches":cond,"returnSites":len(returns),
        "localReturnAssignments":dict(collections.Counter(returns)),"calls":calls,
        "callRoleCounts":dict(collections.Counter(x["role"] for x in calls)),
        "callAttributionCounts":dict(collections.Counter(x["attribution"] for x in calls)),
        "nearbyReturnGuards":sum(x["nearbyReturnGuard"] for x in calls),
        "fullControlFlowRecovered":False,"runtimePathVerified":False}
def read_entry(p):
    with p.open("rb") as f:b=f.read(64)
    if b[:4]!=b"\x7fELF" or b[4]!=1:raise ValueError("ELF32 required")
    return struct.unpack_from((">" if b[5]==2 else "<")+"I",b,24)[0]
def inspect(root,target,names):
    idx=0 if target=="7590" else 1;mips=idx==0
    selected={k:names[k][0] for k in PINS}
    dyn={k:metadata(p,"--dyn-syms") for k,p in selected.items()}
    fsyms={k:functions(dyn[k]) for k in selected}
    imp={k:symbols(dyn[k])[0] for k in selected}
    plan={"meshd":set()}
    if "main" in fsyms["meshd"]:plan["meshd"].add("main")
    else:
        # Exact ELF entry, not claimed as recovered main.
        plan["meshd"].add("@ELF_ENTRY")
    for producer,consumer in (("libmeshd.so.0","meshd"),("libmesh_shared.so.0","meshd"),("libavmuspmesh.so.1.0.0","libmeshd.so.0")):
        plan[producer]=set(fsyms[producer])&imp[consumer]
    if sum(map(len,plan.values()))>MAX_FUNCTIONS:raise ValueError("function scope")
    tool=shutil.which("llvm-objdump") or shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump-17")
    if not tool:raise ValueError("llvm-objdump unavailable")
    result={}
    for k,chosen in plan.items():
        p=selected[k];syms=fsyms[k]
        addr={v[0]&~(0 if mips else 1):n for n,v in syms.items()}
        got=got_targets(metadata(p,"-A")) if mips else {}
        labels=demangle(n for n in chosen if n!="@ELF_ENTRY")
        rows=[]
        for n in sorted(chosen):
            start,size=(read_entry(p),128) if n=="@ELF_ENTRY" else syms[n]
            if not mips:start &= ~1
            kind="ELF_ENTRY" if n=="@ELF_ENTRY" else "MAIN" if n=="main" else role(labels[n])
            if size>MAX_FUNCTION_BYTES:
                rows.append({"functionRole":kind,"status":"SIZE_REFUSED"});continue
            raw=run([tool,"-d","--no-show-raw-insn","--start-address="+str(start),"--stop-address="+str(start+size),str(p)])
            ir=insns(raw)
            if not ir or any(not start<=x[0]<start+size for x in ir):
                rows.append({"functionRole":kind,"status":"DISASSEMBLY_UNCLASSIFIED"});continue
            info=analyze_rows(ir,mips,got,addr)
            # Ordered call-role sequence retained only for main or entry; other
            # functions retain aggregate facts, not source-like reconstruction.
            if kind not in {"MAIN","ELF_ENTRY"}:info.pop("calls")
            rows.append({"functionRole":kind,"status":"DISASSEMBLED",**info})
        result[k]={"componentSha256":digest(p),"selectedFunctions":len(chosen),"gotGlobalEntries":len(got),
                   "disassembledFunctions":sum(r["status"]=="DISASSEMBLED" for r in rows),"functions":rows}
    return result
def main(target,out,donor):
    r={"schema":"public.stock-native-code-recovery/v1","target":target,"status":"NOT_QUALIFIED",
       "vendorExecuted":False,"semanticEquivalenceVerified":False,"runtimePathVerified":False}
    try:
        if os.geteuid()==0:raise ValueError("unprivileged required")
        sys.path.insert(0,str(donor/"scripts"))
        from fritz_qemu_user_probe import acquire_exact
        version,url,size,pin,source=TARGETS[target];idx=0 if target=="7590" else 1
        with tempfile.TemporaryDirectory(prefix="native-code-recovery-") as d:
            t=P(d);image=t/"image"
            r["imageIdentity"]=acquire_exact(image,url=url,expected_size=size,expected_sha256=pin)
            choices=[]
            for root in extract(image,t):
                names,_=index_root(root)
                if all(len(names[k])==1 for k in [*PINS,*UNIT_PINS]):choices.append((root,names))
            if len(choices)!=1:raise ValueError("root cardinality")
            root,names=choices[0]
            if any(digest(names[k][0])!=v[idx] for k,v in PINS.items()) or any(digest(names[k][0])!=v for k,v in UNIT_PINS.items()):raise ValueError("pin mismatch")
            r["components"]=inspect(root,target,names)
            r["stockImageUnchanged"]=digest(image)==pin
            r["selectedComponentsUnchanged"]=all(digest(names[k][0])==v[idx] for k,v in PINS.items())
            if not r["stockImageUnchanged"] or not r["selectedComponentsUnchanged"]:raise ValueError("drift")
            r["status"]="OBSERVED_INSTRUCTIONS" if all(x["selectedFunctions"] and x["selectedFunctions"]==x["disassembledFunctions"] for x in r["components"].values()) else "PARTIAL_INSTRUCTIONS"
    except Exception as e:r["errorClass"]=type(e).__name__
    out.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("CODE_RECOVERY_RECEIPT",json.dumps(r,sort_keys=True),flush=True)
    return 0 if r["status"]=="OBSERVED_INSTRUCTIONS" else 2
class Controls(unittest.TestCase):
    def test_mips_got_and_guard(self):
        ir=insns("100: lw $25, -32700($gp)\n104: jalr $25\n108: nop\n10c: bnez $2, 0x120\n110: nop\n114: jr $ra\n118: addiu $2, $zero, 1\n")
        x=analyze_rows(ir,True,{-32700:"daemon_start"},{})
        self.assertEqual(x["callRoleCounts"],{"DAEMON_LIFECYCLE":1})
        self.assertEqual(x["nearbyReturnGuards"],1)
        self.assertEqual(x["localReturnAssignments"],{"1":1})
        self.assertFalse(x["runtimePathVerified"])
    def test_mips_overwrite_refused(self):
        ir=insns("100: lw $25, -32700($gp)\n104: move $25, $3\n108: jalr $25\n10c: nop\n")
        self.assertEqual(analyze_rows(ir,True,{-32700:"daemon_start"},{})["callRoleCounts"],{"UNATTRIBUTED":1})
    def test_arm_calls_and_guard(self):
        ir=insns("100: bl 0x200 <exit@plt>\n104: cmp r0, #0\n108: bne 0x120\n10c: movs r0, #1\n110: pop {r4, pc}\n")
        x=analyze_rows(ir,False,{},{});self.assertEqual(x["callRoleCounts"],{"PROCESS_TERMINATION":1})
        self.assertEqual(x["nearbyReturnGuards"],1);self.assertEqual(x["localReturnAssignments"],{"1":1})
    def test_return_unknown(self):
        ir=insns("100: mov r1, #1\n104: bx lr\n")
        self.assertEqual(analyze_rows(ir,False,{}, {})["localReturnAssignments"],{"UNKNOWN":1})
    def test_got_parser(self):
        self.assertEqual(got_targets("Global entries:\n 00001234 -32700(gp) 00000000 00000000 FUNC UND daemon_start\n"),{-32700:"daemon_start"})
    def test_symbol_selection(self):
        self.assertEqual(functions("  12: 00001234 16 FUNC GLOBAL DEFAULT 5 main\n 13: 00000000 0 FUNC GLOBAL DEFAULT UND exit\n"),{"main":(0x1234,16)})
if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:unittest.main(argv=[sys.argv[0]])
    else:sys.exit(main(sys.argv[1],P(sys.argv[2]),P(sys.argv[3])))
