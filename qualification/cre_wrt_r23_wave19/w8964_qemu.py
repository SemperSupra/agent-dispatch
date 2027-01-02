#!/usr/bin/env python3
"""Actual QEMU system donor qualification of original W8964 pre-service slice.
No resident service substitution; no execution of the external BLX.
Only temporary pinned public image and isolated synthetic scratch stack.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time

DONOR_PIN="c64f6938dd41b7e3b9e89642ba5eb4155e4b47b0"
LINEAGE_PIN="ec8a52393b25b15e407d9f667fb4fd2f974ebf58"
QEMU="qemu-system-arm"
STACK=0x60010000
SP=STACK+0xf00
START=0x3b038
FRONTIER=0x229c
PCS=[0x3b038,0x3b03c,0x3b040,0x3b044,
     0x23a8,0x23ac,0x23b0,0x23b4,0x23b8,0x23bc,0x23c0,
     0x2254,0x2258,0x225c,0x2260,0x2264,0x2268,0x226c,0x2270,0x2274,
     0x2288,0x228c,0x2290,0x2294,0x2298]

def require(ok,msg):
    if not ok: raise ValueError(msg)

def module(root,path,pin,blob,name):
    require(subprocess.check_output(["git","-C",root,"rev-parse","HEAD"],text=True,timeout=10).strip()==pin,"donor commit")
    p=Path(root)/path; src=p.read_bytes()
    require(hashlib.sha1(("blob "+str(len(src))+"\0").encode()+src).hexdigest()==blob,"donor blob")
    spec=importlib.util.spec_from_file_location(name,p)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def scratch_read(g):
    chunks=[]
    for a in range(STACK,STACK+4096,256):
        r=g.command("m%x,100"%a)
        require(len(r)==512,"scratch read length")
        chunks.append(bytes.fromhex(r))
    return b"".join(chunks)

def trial(q,image,seed,fill):
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"ephemeral-image.bin";path.write_bytes(image)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0));port=listener.getsockname()[1]
        args=[QEMU,"-M","vexpress-a9,audiodev=noaudio","-cpu","cortex-a9","-smp","1","-m","256",
            "-nodefaults","-display","none","-monitor","none","-serial","null","-nic","none",
            "-audiodev","none,id=noaudio","-S","-gdb","tcp:127.0.0.1:%d"%port,"-bios",str(path)]
        with tempfile.TemporaryFile() as err:
            proc=subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=err)
            try:
                until=time.monotonic()+12
                while True:
                    if proc.poll() is not None:
                        err.seek(0)
                        detail=err.read(4096).decode("utf-8","replace").replace(str(tmp),"<ephemeral>")
                        raise RuntimeError("QEMU startup failed: "+str(proc.returncode)+" "+detail[-180:])
                    try:sock=socket.create_connection(("127.0.0.1",port),timeout=1);break
                    except OSError:
                        if time.monotonic()>until:raise TimeoutError("loopback GDB unavailable")
                        time.sleep(.1)
                with sock:
                    sock.settimeout(8);g=q.RSP(sock)
                    for a in PCS+[FRONTIER,0x2840]:g.read_word(a,image)
                    # Explicitly admitted test-fixture scratch RAM and registers only.
                    before=bytes([fill])*4096
                    for a in range(STACK,STACK+4096,256):
                        require(g.command("M%x,100:%s"%(a,before[:256].hex()))=="OK","scratch fixture write")
                    require(scratch_read(g)==before,"scratch fixture readback")
                    values=[(seed+i*17)&0xffffffff for i in range(13)]+[SP,0x60012000,START]
                    old=g.command("g")
                    require(len(old)>=128,"register packet length")
                    payload=b"".join(x.to_bytes(4,"little") for x in values).hex()+old[128:]
                    require(g.command("G"+payload)=="OK","fixture register set")
                    require(g.regs()==values,"fixture register readback")
                    for i,pc in enumerate(PCS):
                        require(g.regs()[15]==pc,"unexpected pre-step PC "+hex(pc))
                        g.read_word(pc,image)
                        g.step()
                        nxt=PCS[i+1] if i+1<len(PCS) else FRONTIER
                        require(g.regs()[15]==nxt,"unexpected successor "+hex(pc))
                    r=g.regs()
                    require(r[:4]==[0x56664,SP-80,11143,0],"resident operand witness mismatch")
                    require(r[13]==SP-80 and r[15]==FRONTIER,"stack/PC frontier")
                    g.read_word(FRONTIER,image)
                    after=scratch_read(g)
                    lo=SP-80-STACK;hi=SP-STACK
                    require(after[:lo]==before[:lo] and after[hi:]==before[hi:],"unexpected scratch mutation")
                    # No external BLX executed and no service return supplied.
                    return {"stepped_original_instructions":len(PCS),"stop_pc":hex(r[15]),
                        "r0":hex(r[0]),"r1_stack_offset":r[1]-SP,"r2":r[2],"r3":r[3],
                        "sp_delta":r[13]-SP,"scratch_outside_stack_envelope_unchanged":True,
                        "stack_sha256":hashlib.sha256(after).hexdigest(),"external_call_executed":False}
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)

def main():
    report={"schema":"rdte.w8964.qemu-pre-resident/1","verdict":"NOT_RUN","cases":[],
      "claim_ceiling":"ORIGINAL_BOUNDED_PRECALL_CROSS_ENGINE_WITNESS","synthetic_stack_and_initial_registers":True,
      "resident_service_proven":False,"full_cre":False,"native_boot":False,"physical_access":False}
    try:
        q=module("historical-qemu","qualification/cre_wrt_r23_wave18/sd8887_qemu.py",DONOR_PIN,"997c24a0e34b3ccabd41c63dd2150d03039f894c","qemu_donor")
        l=module("historical-lineage","qualification/cre_wrt_r23_wave17/lineage.py",LINEAGE_PIN,"7addf8e7b2e36a06a1119b49f2b9bb821b7b73da","lineage_donor")
        _,commit,blob=l.SOURCES[0];data=l.acquire(commit,blob);n,ranges=l.parse(data);image=bytes(ranges[0][2])
        require(l.sha(data)==l.BASE_SHA and l.sha(image)==l.LOW_SHA and n==856,"original identity")
        w=l.word(image,FRONTIER)
        require(w>>25==0x7d and l.branch(w,FRONTIER)==0xffff4c58,"external branch proof")
        require(not any(a<=0xffff4c58 and 0xffff4c5a<=b for a,b,_ in ranges),"target unexpectedly downloaded")
        report.update({"source_sha256":l.sha(data),"low_sha256":l.sha(image),
            "qemu_version":subprocess.check_output([QEMU,"--version"],text=True,timeout=8).splitlines()[0]})
        for seed in (0,0xffffffff):
            for fill in (0xa5,0x5a):
                a=trial(q,image,seed,fill);b=trial(q,image,seed,fill)
                require(a==b,"replication disagreement")
                report["cases"].append({"seed":seed,"fill":fill,"replicates":2,"observed":a})
        report["verdict"]="PASS_QEMU_SYSTEM_PRE_RESIDENT_CALL"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:250]}
    out=Path("out-w8964-qemu");out.mkdir(exist_ok=True)
    (out/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True))
    return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__":raise SystemExit(main())
