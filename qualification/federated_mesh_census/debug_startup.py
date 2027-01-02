#!/usr/bin/env python3
"""Isolated QEMU/GDB startup-path witness. Public pinned image only."""
import collections,json,os,pathlib,re,resource,shlex,shutil,signal,struct,subprocess,sys,tempfile,time,unittest
from census import TARGETS,extract,digest
from abi import PINS,metadata
from loader import UNIT_PINS,index_root,contained_regular,interpreter,unit_facts,guest_name
from native_probe import QEMU_PATH,MAX_TRACE,verify_scope,prepare_mounts,drop_and_chroot
from runtime_screen import install_runtime
from tmp_screen import install_tmp
from kernel_witness import namespace_children,retire
from native_code_re import functions,read_entry,run,insns,call,target_for,got_targets,demangle,role
from logging_doe import Sink,verify_mount,probe
P=pathlib.Path
PORT=23456
def elf_ranges(p):
    data=p.read_bytes()
    if data[:5]!=b"\x7fELF\x01":raise ValueError("ELF32 required")
    e=">" if data[5]==2 else "<"
    typ=struct.unpack_from(e+"H",data,16)[0]
    phoff=struct.unpack_from(e+"I",data,28)[0];ents,n=struct.unpack_from(e+"HH",data,42)
    if ents<32 or n>128 or phoff+ents*n>len(data):raise ValueError("program header bounds")
    ex=[];files=[]
    for i in range(n):
        t,off,v,_,f,m,flags,_=struct.unpack_from(e+"8I",data,phoff+i*ents)
        if t==1 and flags&1:
            if off+f>len(data) or f>m:raise ValueError("segment bounds")
            ex.append([v,v+m]);files.append([v,off,f])
    if not ex:raise ValueError("no executable segments")
    return typ,ex,files
def plan_for(p,mips):
    typ,ex,files=elf_ranges(p);entry=read_entry(p)
    fs=functions(metadata(p,"--dyn-syms"));main=fs.get("main")
    tool=shutil.which("llvm-objdump") or shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump-17")
    if not tool:raise ValueError("disassembler absent")
    def disasm(a,n):
        return insns(run([tool,"-d","--no-show-raw-insn","--start-address="+str(a),"--stop-address="+str(a+n),str(p)]))
    rows=disasm(entry&~1,128);entrycalls=[a for a,op,args in rows if call(op,mips)]
    out={"file":str(p),"mips":mips,"elfType":typ,"entry":entry,"executableRanges":ex,"fileRanges":files,
         "main":main,"entryCall":entrycalls[0] if len(entrycalls)==1 else None,"mainSites":[]}
    if main:
        a,size=main
        if size>65536:raise ValueError("main bounds")
        ir=disasm(a&~1,size);got=got_targets(metadata(p,"-A")) if mips else {}
        addr={v[0]&~(0 if mips else 1):n for n,v in fs.items()}
        targets=[(i,*target_for(ir,i,mips,got,addr)) for i,(_,op,_) in enumerate(ir) if call(op,mips)]
        labels=demangle(n for _,n,_ in targets if n)
        out["mainSites"]=[{"ordinal":j+1,"address":ir[i][0],"role":role(labels.get(n,n)),"attribution":method} for j,(i,n,method) in enumerate(targets)]
    return out
def listening():
    for line in P("/proc/net/tcp").read_text().splitlines()[1:]:
        f=line.split()
        if len(f)>3 and f[1].endswith(":"+format(PORT,"04X")) and f[3]=="0A":return True
    return False
def bounded():
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_TRACE,MAX_TRACE))
def helper(root,target,uid,gid,out):
    r={"status":"NOT_QUALIFIED","nativeMesh":False,"serviceReadyVerified":False}
    sink=None;q=None;dbg=None
    try:
        if os.getpid()!=1 or os.geteuid()!=0 or not uid or not gid:raise ValueError("isolation identity")
        r["isolation"]=verify_scope();cap=int(P("/proc/sys/kernel/cap_last_cap").read_text())
        if not 0<=cap<=63:raise ValueError("capability bound")
        names,_=index_root(root);mesh=names["meshd"][0];idx=0 if target=="7590" else 1
        if len(names["meshd"])!=1 or digest(mesh)!=PINS["meshd"][idx]:raise ValueError("component identity")
        plan=plan_for(mesh,idx==0)
        r.update(prepare_mounts(root))
        r["runtimeTreatment"]=install_runtime(root,"PRESENT_RW",uid,gid)
        r["tmpTreatment"]=install_tmp(root,True,uid,gid)
        path=verify_mount(root);sink=Sink(path)
        if probe(root,uid,gid,cap,sink)!="SUCCESS":raise ValueError("logging probe")
        if namespace_children() or listening():raise ValueError("unexpected namespace state")
        with tempfile.TemporaryDirectory(prefix="debug-observer-") as d:
            s=P(d);planpath=s/"plan.json";receipt=s/"receipt.json";cmd=s/"commands.gdb";trace=s/"target.err"
            planpath.write_text(json.dumps(plan))
            script=P(__file__).with_name("guest_debug_script.py").resolve()
            cmd.write_text("\n".join(["set auto-load off","set debuginfod enabled off","set pagination off","set confirm off",
                "set remotetimeout 5","set sysroot "+str(root),"file "+str(mesh),"target remote 127.0.0.1:"+str(PORT),
                "python exec(compile(open("+repr(str(script))+").read(),"+repr(str(script))+",'exec'))"])+"\n")
            env={"PATH":"/bin:/usr/bin","HOME":"/","LANG":"C","LC_ALL":"C","QEMU_LD_PREFIX":"/"}
            with trace.open("wb") as err,(s/"target.out").open("wb") as stdout,(s/"debug.out").open("wb") as debugout:
                q=subprocess.Popen([QEMU_PATH,"-cpu","24KEc" if idx==0 else "max","-strace","-g",str(PORT),guest_name(root,mesh)],
                    stdin=subprocess.DEVNULL,stdout=stdout,stderr=err,env=env,close_fds=True,start_new_session=True,
                    preexec_fn=lambda:drop_and_chroot(root,uid,gid,cap))
                end=time.monotonic()+5
                while not listening() and q.poll() is None and time.monotonic()<end:time.sleep(.025)
                if not listening():raise ValueError("debugger listen not observed")
                debugger=shutil.which("gdb-multiarch")
                if not debugger:raise ValueError("debugger missing")
                dbgenv={"PATH":"/usr/bin:/bin","HOME":str(s),"LANG":"C","LC_ALL":"C",
                        "CRE_DEBUG_PLAN":str(planpath),"CRE_DEBUG_RECEIPT":str(receipt),"DEBUGINFOD_URLS":""}
                dbg=subprocess.Popen([debugger,"--nx","--nh","--batch","-x",str(cmd)],stdin=subprocess.DEVNULL,stdout=debugout,
                    stderr=subprocess.STDOUT,env=dbgenv,close_fds=True,start_new_session=True,preexec_fn=bounded)
                end=time.monotonic()+45
                while dbg.poll() is None and time.monotonic()<end:
                    sink.drain();time.sleep(.025)
                if dbg.poll() is None:dbg.kill();dbg.wait(timeout=2);r["debuggerTimeout"]=True
                else:r["debuggerExitCode"]=dbg.returncode
                sink.drain()
                if receipt.is_file():r["debugger"]=json.loads(receipt.read_text())
                else:r["debugger"]={"status":"NO_RECEIPT"}
                try:q.wait(timeout=2)
                except subprocess.TimeoutExpired:r["targetStillRunningAfterObserver"]=True
                r["targetExitCode"]=q.poll()
                r["targetExitedBeforeRetirement"]=q.poll() is not None
                r["traceAtByteLimit"]=trace.stat().st_size>=MAX_TRACE
                r["capture"]=sink.report()
                r["retirement"]=retire(q);q=None
        d=r.get("debugger",{})
        if d.get("runtimePathVerified") and d.get("stockCodeWitness") and r["targetExitedBeforeRetirement"] and d.get("observedExitCode")==r["targetExitCode"] and r["retirement"]["allNamespaceChildrenRetired"] and not r["traceAtByteLimit"]:
            r["status"]="OBSERVED_DEBUGGER_PATH"
        else:r["status"]="PARTIAL_DEBUGGER_PATH"
    except Exception as e:r["errorClass"]=type(e).__name__
    finally:
        if dbg is not None and dbg.poll() is None:dbg.kill();dbg.wait(timeout=2)
        if q is not None:
            try:r["retirement"]=retire(q)
            except Exception:r["retirementRefused"]=True
        if sink is not None:
            try:sink.close();r["loggingSocketRetired"]=not path.exists()
            except Exception:r["loggingSocketRetired"]=False
        out.write_text(json.dumps(r,sort_keys=True)+"\n")
    return 0
def main(target,out,donor):
    r={"schema":"public.stock-debug-startup/v1","target":target,"status":"NOT_QUALIFIED","nativeMesh":False,"serviceReadyVerified":False}
    try:
        if os.geteuid()==0 or os.getegid()==0:raise ValueError("unprivileged acquisition required")
        sys.path.insert(0,str(donor/"scripts"))
        from fritz_qemu_user_probe import acquire_exact
        version,url,size,pin,source=TARGETS[target];idx=0 if target=="7590" else 1
        with tempfile.TemporaryDirectory(prefix="stock-debug-startup-") as d:
            t=P(d);image=t/"image"
            r["imageIdentity"]=acquire_exact(image,url=url,expected_size=size,expected_sha256=pin)
            choices=[]
            for root in extract(image,t):
                names,_=index_root(root)
                if all(len(names[k])==1 for k in [*PINS,*UNIT_PINS]):choices.append((root,names))
            if len(choices)!=1:raise ValueError("root cardinality")
            root,names=choices[0];cohort={k:names[k][0] for k in PINS}
            if any(digest(p)!=PINS[k][idx] for k,p in cohort.items()) or any(digest(names[k][0])!=v for k,v in UNIT_PINS.items()):raise ValueError("component pins")
            unit=unit_facts(root,names["meshd.service"][0],cohort["meshd"])
            if unit["entrypoint"]!="EXACT_PINNED_MESHD" or unit["argumentCount"]!=0:raise ValueError("unit entry")
            qemu=shutil.which("qemu-mips-static" if idx==0 else "qemu-arm-static")
            if not qemu or interpreter(metadata(P(qemu),"-l")) is not None:raise ValueError("static emulator")
            q=root/QEMU_PATH.lstrip("/")
            if q.exists() or q.is_symlink():raise ValueError("overlay collision")
            shutil.copyfile(qemu,q);q.chmod(0o555)
            receipt=t/"namespace.json"
            cp=subprocess.run(["sudo","-n","unshare","--net","--pid","--fork","--kill-child","--mount","--propagation","private","--mount-proc","--ipc","--uts",
                sys.executable,str(P(__file__).resolve()),"namespace",str(root),target,str(os.getuid()),str(os.getgid()),str(receipt)],
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=80)
            r["namespaceExitCode"]=cp.returncode
            r["observation"]=json.loads(receipt.read_text()) if receipt.is_file() else {"status":"NO_RECEIPT"}
            r["stockImageUnchanged"]=digest(image)==pin
            r["selectedComponentsUnchanged"]=all(digest(p)==PINS[k][idx] for k,p in cohort.items())
            if not r["stockImageUnchanged"] or not r["selectedComponentsUnchanged"]:raise ValueError("stock drift")
            r["status"]=r["observation"]["status"]
    except Exception as e:r["errorClass"]=type(e).__name__
    out.write_text(json.dumps(r,indent=2,sort_keys=True)+"\n")
    print("DEBUG_STARTUP_RECEIPT",json.dumps(r,sort_keys=True),flush=True)
    return 0 if r["status"]=="OBSERVED_DEBUGGER_PATH" else 2
class Controls(unittest.TestCase):
    def test_bad_elf(self):
        with tempfile.TemporaryDirectory() as d:
            p=P(d)/"bad";p.write_bytes(b"fixture")
            with self.assertRaises(ValueError):elf_ranges(p)
    def test_exec_segments(self):
        with tempfile.TemporaryDirectory() as d:
            p=P(d)/"elf";b=bytearray(128);b[:6]=b"\x7fELF\x01\x01"
            struct.pack_into("<H",b,16,2);struct.pack_into("<I",b,28,52);struct.pack_into("<HH",b,42,32,1)
            struct.pack_into("<8I",b,52,1,84,4096,0,44,44,5,4096)
            p.write_bytes(b);self.assertEqual(elf_ranges(p),(2,[[4096,4140]],[[4096,84,44]]))
if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:unittest.main(argv=[sys.argv[0]])
    elif sys.argv[1]=="namespace":sys.exit(helper(P(sys.argv[2]),sys.argv[3],int(sys.argv[4]),int(sys.argv[5]),P(sys.argv[6])))
    else:sys.exit(main(sys.argv[1],P(sys.argv[2]),P(sys.argv[3])))
