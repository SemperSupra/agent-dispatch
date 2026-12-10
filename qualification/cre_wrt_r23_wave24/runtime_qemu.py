#!/usr/bin/env python3
"""Independent system-mode QEMU execution of the composed ARM runtime.
Rebuild the exact historical 644-byte fragment, then relocate ONLY its two
synthetic arena/stack constants into the VExpress donor's RAM. Compare
the same relocated executable in QEMU and Unicorn. No target board or SDIO.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import resource
import socket
import struct
import subprocess
import sys
import tempfile
import time

W22="b21073ae9758e7775420340b7008f30b61ee6e81"
W23="034d0611f959733e1194eb1c5facdb8f8e84cd0b"
CORRECTIVE="0ed03f039eef08f99559c8fd3a0995459c6413c6"
QPIN="c64f6938dd41b7e3b9e89642ba5eb4155e4b47b0"
DIR=Path("historical-wave22/qualification/cre_wrt_r23_wave22")
sys.path.insert(0,str(DIR.resolve()))
from arm_build import build, verified_file, require,sha, BASE

OUT=Path("out-runtime-qemu")
SCRATCH=0x60010000
STACK=0x60020000
SP=STACK+0xf00
STOP=0x11000
PAGE=4096
TREATMENTS=("valid","short_capacity","wrong_pointer","short_request",
            "wrong_command","wrong_selector","nonzero_result")

def module(p,name):
    spec=importlib.util.spec_from_file_location(name,p)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def replace_once(path,old,new,dst):
    b=path.read_bytes()
    require(b.count(old)==1,"fixture relocation source drift")
    dst.write_bytes(b.replace(old,new))
    return dst

def memread(g,a,n):
    out=[]
    for offset in range(0,n,256):
        count=min(256,n-offset)
        r=g.command("m%x,%x"%(a+offset,count))
        require(len(r)==2*count,"GDB read length")
        out.append(bytes.fromhex(r))
    return b"".join(out)

def memwrite(g,a,b):
    require(a in (SCRATCH,STACK) and len(b)==PAGE,"unadmitted GDB write")
    for off in range(0,len(b),256):
        chunk=b[off:off+256]
        require(g.command("M%x,%x:%s"%(a+off,len(chunk),chunk.hex()))=="OK","scratch fixture write")
    require(memread(g,a,len(b))==b,"scratch readback")

def trial(q,code,entry,seed,treatment):
    before=bytearray((i*37+(i>>4)*13+seed)&255 for i in range(PAGE))
    pkt=bytearray(struct.pack("<HHHH",0x97,137,0x1234,0)+bytes([0])+bytes([0xa5])*128)
    args=[SCRATCH,512,137]
    if treatment=="short_capacity":args[1]=511
    if treatment=="wrong_pointer":args[0]=0
    if treatment=="short_request":args[2]=136
    if treatment=="wrong_command":pkt[0]=0x98
    if treatment=="wrong_selector":pkt[8]=1
    if treatment=="nonzero_result":pkt[6]=1
    before[128:265]=pkt
    stack=bytes([0x5a])*PAGE
    regs=[(seed+17*i)&0xffffffff for i in range(13)]+[STACK+0x100,STOP,entry]
    regs[:3]=args
    with tempfile.TemporaryDirectory() as td:
        td=Path(td);img=td/"fixture.bin";trace=td/"trace.log"
        # VExpress low flash alias: code at its original linked address.
        img.write_bytes(bytes(BASE)+code)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0));port=listener.getsockname()[1]
        def limit():resource.setrlimit(resource.RLIMIT_FSIZE,(4*1024*1024,4*1024*1024))
        argv=["qemu-system-arm","-M","vexpress-a9,audiodev=noaudio","-cpu","cortex-a9","-smp","1","-m","256",
            "-nodefaults","-display","none","-monitor","none","-serial","null","-nic","none",
            "-audiodev","none,id=noaudio","-S","-gdb","tcp:127.0.0.1:%d"%port,
            "-bios",str(img),"-singlestep","-d","exec,nochain","-D",str(trace)]
        with tempfile.TemporaryFile() as err:
            p=subprocess.Popen(argv,stdout=subprocess.DEVNULL,stderr=err,preexec_fn=limit)
            try:
                until=time.monotonic()+12
                while True:
                    if p.poll() is not None:
                        err.seek(0)
                        raise RuntimeError("QEMU startup "+str(p.returncode)+": "+err.read(4096).decode(errors="replace")[-350:])
                    try:sock=socket.create_connection(("127.0.0.1",port),timeout=1);break
                    except OSError:
                        if time.monotonic()>until:raise TimeoutError("loopback GDB unavailable")
                        time.sleep(.1)
                with sock:
                    sock.settimeout(12);g=q.RSP(sock)
                    require(memread(g,BASE,len(code))==code,"code readback")
                    memwrite(g,SCRATCH,bytes(before));memwrite(g,STACK,stack)
                    old=g.command("g");require(len(old)>=128,"register packet")
                    payload=b"".join(x.to_bytes(4,"little") for x in regs).hex()+old[128:]
                    require(g.command("G"+payload)=="OK" and g.regs()==regs,"fixture GPRs")
                    require(g.command("Z1,%x,4"%STOP)=="OK","hardware stop admission")
                    stop=g.command("c")
                    require(stop.startswith(("S05","T05")),"non-breakpoint stop")
                    observed=g.regs()
                    require(observed[15]==STOP and observed[13]==SP,"return boundary/stack")
                    require(observed[4:12]==regs[4:12],"callee-saved GPRs")
                    actual=memread(g,SCRATCH,PAGE)
                    stack_after=memread(g,STACK,PAGE)
                    require(stack_after[:0x800]==stack[:0x800] and stack_after[0xf00:]==stack[0xf00:],"stack envelope")
                    require(memread(g,BASE,len(code))==code,"code changed")
                    result={"seed":seed,"treatment":treatment,"rc":observed[0],"scratch_sha256":sha(actual),
                      "scratch_unchanged":actual==bytes(before),"return_boundary":hex(observed[15]),
                      "callee_saved_and_stack_preserved":True}
            finally:
                if p.poll() is None:
                    p.terminate()
                    try:p.wait(timeout=5)
                    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
        require(trace.is_file() and 0<trace.stat().st_size<=4*1024*1024,"execution trace size")
        lines=trace.read_text(errors="replace").splitlines()
        pcs=[]
        for line in lines:
            if "Trace " not in line:continue
            m=re.search(r"\[[0-9a-fA-F]+/([0-9a-fA-F]+)/",line)
            require(m is not None,"unparsed QEMU execution trace")
            pcs.append(int(m.group(1),16))
        require(pcs and pcs[0]==entry and len(pcs)<=10000,"bounded trace")
        require(all(BASE<=a<BASE+len(code) and a%4==0 for a in pcs if a!=STOP),"execution outside code envelope")
        require(STOP not in pcs or pcs[-1]==STOP and pcs.count(STOP)==1,"unexpected return trace")
        result["trace_callbacks"]=len(pcs)
        result["trace_pc_sha256"]=sha(b"".join(x.to_bytes(4,"little") for x in pcs))
        return result

def main():
    report={"schema":"rdte.sd8887.composed-runtime-qemu-cross-engine/1","verdict":"NOT_RUN","cases":[],
      "claim_ceiling":"SOURCE_BUILT_RELOCATED_ARM_FIXTURE_CROSS_ENGINE_ONLY",
      "board":"QEMU VExpress-A9 CPU donor; not WRT or SD8887",
      "actual_target_memory_map":False,"actual_target_reset":False,"firmware_loader_container":False,
      "native_sdio":False,"physical_access":False,"full_cre":False}
    try:
        verified_file("historical-wave22","qualification/cre_wrt_r23_wave22/arm_build.py",W22,"64a1d0be860b580953750056cc239463c8522322")
        q=module(verified_file("historical-qemu","qualification/cre_wrt_r23_wave18/sd8887_qemu.py",QPIN,
                 "997c24a0e34b3ccabd41c63dd2150d03039f894c"),"qemu_donor")
        u=module(verified_file("historical-corrective","qualification/cre_wrt_r23_wave23_aux_corrective/runtime_test.py",CORRECTIVE,
                 "8cb0e81f5693c9bde621327a59bb2162b3767956"),"unicorn_donor")
        require(u.__version__=="2.1.4","Unicorn version")
        region=verified_file("historical-region","qualification/cre_wrt_r23_wave21/region_init.c",
            "9e3be5ea8280f8e4456da1e1fc719880e1e529db","4bee5a4c127e83e329e4dde4179aef2474dde070")
        version=verified_file("historical-diag","qualification/cre_wrt_r23_wave4/version_query.S",
            "0c74d6cf812625f0b961f5fa87189d672ae37d03","e94ee92cadf3e7ec8e7149371f9b946a7f916270")
        backend=verified_file("historical-wave22","qualification/cre_wrt_r23_wave22/memory/backend.c",W22,"23e122319bf2da915a5209b302148beeb2e8895e")
        header=verified_file("historical-wave22","qualification/cre_wrt_r23_wave22/memory/string.h",W22,"ac881af8b0117c0d09ae396062d7c750985a2bf3")
        startup=verified_file("historical-wave23","qualification/cre_wrt_r23_wave23/startup.S",W23,"2394a363e1e24dd67fd5c6cf8b2fefbe1cd1447c")
        runtime=verified_file("historical-wave23","qualification/cre_wrt_r23_wave23/runtime.c",W23,"eb317361e0d4ecf7066aaa100db79c8a37fb03a0")
        original,_,original_info=build(OUT/"historical","runtime_start",[startup,runtime,region,version,backend],["-I"+str(header.parent)])
        require(len(original)==644 and sha(original)=="0f66310787f97444f13c72bd1fd48d7056cb0b5db67f432d5a215df2b58dc222","predecessor binary identity")
        report["historical_build"]=original_info
        with tempfile.TemporaryDirectory() as td:
            td=Path(td)
            relocated_start=replace_once(startup,b"0x20000f00",b"0x60020f00",td/"startup.S")
            relocated_runtime=replace_once(runtime,b"0x10000000",b"0x60010000",td/"runtime.c")
            sources=[relocated_start,relocated_runtime,region,version,backend]
            own,entry,info=build(OUT/"build","runtime_start",sources,["-I"+str(header.parent)])
            other,entry2,info2=build(OUT/"replica","runtime_start",sources,["-I"+str(header.parent)])
            require(own==other and entry==entry2 and info["elf_sha256"]==info2["elf_sha256"] and entry==BASE and len(own)<PAGE,"relocated build identity")
        report["source_built"]=info
        report["fixture_relocation"]={"arena":hex(SCRATCH),"stack_top":hex(SP),"stop":hex(STOP),
              "historical_binary_identical_to_relocated":own==original}
        report["qemu_version"]=subprocess.check_output(["qemu-system-arm","--version"],text=True,timeout=10).splitlines()[0]
        u.SCRATCH=SCRATCH;u.STACK=STACK;u.SP=SP;u.STOP=STOP
        for seed in (0x1234,0x9876):
            for t in TREATMENTS:
                ref=u.execute(own,entry,seed,t)
                actual=trial(q,own,entry,seed,t)
                require(actual["rc"]==ref["rc"] and actual["scratch_sha256"]==ref["scratch_sha256"],"cross-engine mismatch")
                if not ref["init_completed"]:require(actual["scratch_unchanged"],"geometry denial effect")
                report["cases"].append({"qemu":actual,"unicorn":ref,"same_scratch_and_return":True})
        require(len(report["cases"])==14,"case count")
        report["verdict"]="PASS_RELOCATED_RUNTIME_QEMU_UNICORN_DIFFERENTIAL"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:800]}
    OUT.mkdir(exist_ok=True)
    (OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True))
    return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__":raise SystemExit(main())
