#!/usr/bin/env python3
"""Native QEMU QTest/QMP + source-known MIPS TCG, synthetic internal descriptor only."""
from pathlib import Path
import hashlib,json,re,socket,struct,subprocess,sys,tempfile,time

BASE=0x1c000000
SRC,DST,COUNT,GO,STEP,ACK,STATUS,RESULT=(BASE+x for x in range(0x1000,0x1020,4))
BUF=BASE+0x1040
CLOCK_STATE,CLOCK_ON,CLOCK_OFF=BASE+0x1ffe4,BASE+0x1ffe8,BASE+0x1ffec
VERSION=BASE+0x1fffc
EXPECTED=(b"\x00\x01\x02\x01\x2a\x00E")
def req(c,label):
    if not c: raise ValueError(label)
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def wait_for(pred,p):
    deadline=time.monotonic()+15
    while time.monotonic()<deadline:
        if pred():return
        req(p.poll() is None,"process exited")
        time.sleep(.025)
    raise TimeoutError("witness deadline")
def stop(p):
    if p.poll() is None:
        p.terminate()
        try:p.wait(5)
        except subprocess.TimeoutExpired:p.kill();p.wait(5)
def cmd(binary,bios,diag,log):
    return [str(binary),"-machine","cre-eip97-lab","-cpu","24Kf","-m","32","-nodefaults",
            "-display","none","-monitor","none","-serial","none","-nic","none","-bios",str(bios),
            "-chardev",f"file,id=crediag,path={diag}","-d","guest_errors","-D",str(log)]
def recv(f):
    b=f.readline(65537);req(b and len(b)<=65536,"QMP frame")
    return json.loads(b)
def qmp(f,command,i,reset=False):
    f.write((json.dumps({"execute":command,"id":i})+"\n").encode())
    reply=event=False
    for _ in range(32):
        x=recv(f)
        if x.get("id")==i:
            req("return" in x and "error" not in x,"QMP response");reply=True
        if x.get("event")=="RESET":event=True
        if reply and (event or not reset):return event
    raise ValueError("QMP missing response/reset")
def qtest(binary,root):
    bios=root/"qtest.bin";bios.write_bytes(bytes(4096));diag=root/"qtest.diag";log=root/"qtest.log"
    qs=root/"q.sock";ms=root/"m.sock";err=root/"qtest.stderr";trace=[]
    with err.open("wb") as fd:
        proc=subprocess.Popen(cmd(binary,bios,diag,log)+["-accel","qtest","-S","-qtest",f"unix:{qs},server=on,wait=off","-qmp",f"unix:{ms},server=on,wait=off"],stdout=subprocess.DEVNULL,stderr=fd)
        try:
            wait_for(lambda:qs.exists() and ms.exists(),proc)
            with socket.socket(socket.AF_UNIX) as q,socket.socket(socket.AF_UNIX) as m:
                q.settimeout(8);m.settimeout(8);q.connect(str(qs));m.connect(str(ms))
                with q.makefile("rwb",buffering=0) as fq,m.makefile("rwb",buffering=0) as fm:
                    req("QMP" in recv(fm),"QMP greeting");qmp(fm,"qmp_capabilities",1)
                    def ask(c):
                        fq.write((c+"\n").encode())
                        a=fq.readline(512).decode().strip();trace.append([c,a])
                        req(a=="OK" or a.startswith(("OK ","FAIL ")),"QTest response")
                        return a
                    def rd(a):
                        x=re.fullmatch(r"OK\s+0x([0-9a-fA-F]+)",ask(f"readl {a:#x}"))
                        req(x is not None,"readback");return int(x.group(1),16)
                    def wr(a,v):
                        req(ask(f"writel {a:#x} {v:#x}")=="OK","QTest transport")
                    def words():return [rd(BUF+i*4) for i in range(16)]
                    initial=words();req(initial==[0]*16 and rd(STATUS)==0 and rd(CLOCK_STATE)==0 and rd(VERSION)==0xe1970001,"initial")
                    wr(COUNT,3);req(rd(COUNT)==0,"clock denied")
                    wr(CLOCK_ON,1)
                    for i in range(16):wr(BUF+4*i,i+100)
                    reference=list(range(100,116));req(words()==reference,"initial scratch")
                    def prepare(s,d,n):
                        wr(SRC,s);wr(DST,d);wr(COUNT,n);wr(GO,1)
                    prepare(1,8,3);req(rd(STATUS)==1 and rd(RESULT)==0,"busy")
                    wr(SRC,7);wr(BUF,42);wr(GO,1);req(rd(SRC)==1 and words()==reference,"busy immutable")
                    wr(CLOCK_OFF,1);wr(STEP,1);req(rd(STATUS)==1 and words()==reference,"clock pause")
                    wr(CLOCK_ON,1);wr(STEP,1);expect=reference.copy();expect[8:11]=reference[1:4]
                    req(rd(STATUS)==2 and rd(RESULT)==3 and words()==expect,"completion")
                    wr(STEP,1);req(words()==expect,"repeated step denied")
                    wr(ACK,1);req(rd(STATUS)==0 and rd(RESULT)==0,"ack")
                    faults=[]
                    for s,d,n in ((0,1,2),(0,15,2),(0,1,0),(0xffffffff,0,1),(0,1,0xffffffff)):
                        prepare(s,d,n);req(rd(STATUS)==3 and rd(RESULT)==0,"fault")
                        wr(STEP,1);req(words()==expect,"fault immutable")
                        faults.append([s,d,n]);wr(ACK,1);req(rd(STATUS)==0,"fault ack")
                    stages=[]
                    for stage in (1,2,3):
                        wr(BUF,123)
                        if stage==3:prepare(0,0,1)
                        else:
                            prepare(0,8,1)
                            if stage==2:wr(STEP,1)
                        req(rd(STATUS)==stage,"reset stage")
                        event=qmp(fm,"system_reset",stage+1,True);req(event,"missing reset")
                        req(rd(CLOCK_STATE)==0 and rd(STATUS)==0 and rd(RESULT)==0 and rd(SRC)==0 and rd(DST)==0 and rd(COUNT)==0 and words()==initial,"reset state")
                        stages.append(stage);wr(CLOCK_ON,1)
                    req(proc.poll() is None,"process prematurely retired")
        finally:stop(proc)
    logs=log.read_text(errors="replace")
    req(logs.count("CRE_DESC_REFUSED_WRITE")==11,"exact refused-write count")
    return {"pass":True,"resetStages":stages,"negativeFaults":faults,"initial":initial,"copyResult":expect,
            "refusedWrites":logs.count("CRE_DESC_REFUSED_WRITE"),"transactions":trace,
            "stderrSha256":sha(err),"guestErrorsSha256":sha(log),"processRetired":proc.poll() is not None}

def mips_bios(path):
    words=[]
    def emit(x):words.append(x)
    def lui(reg,imm):emit(0x3c000000|(reg<<16)|(imm&0xffff))
    def addiu(reg,imm):emit(0x24000000|(reg<<16)|(imm&0xffff))
    def sw(reg,base,off):emit(0xac000000|(base<<21)|(reg<<16)|(off&0xffff))
    def lw(reg,base,off):emit(0x8c000000|(base<<21)|(reg<<16)|(off&0xffff));emit(0)
    def sb(reg,base,off):emit(0xa0000000|(base<<21)|(reg<<16)|(off&0xffff))
    # MIPS KSEG1 synthetic aperture. t0=base; t1=clock page; t4=diag.
    lui(8,0xbc00);lui(9,0xbc02);lui(12,0xbb00)
    addiu(10,1);sw(10,9,-24)
    def write(off,val):addiu(10,val);sw(10,8,off)
    def witness(off):lw(11,8,off);sb(11,12,0)
    witness(0x1018)
    write(0x1040,42);write(0x1000,0);write(0x1004,8);write(0x1008,1);write(0x100c,1)
    witness(0x1018);write(0x1010,1);witness(0x1018);witness(0x101c);witness(0x1060)
    write(0x1014,1);witness(0x1018);addiu(11,69);sb(11,12,0)
    emit(0x1000ffff);emit(0)
    path.write_bytes(struct.pack(">"+str(len(words))+"I",*words))
def tcg(binary,root):
    bios=root/"guest.bin";mips_bios(bios);diag=root/"guest.diag";log=root/"guest.log";err=root/"guest.stderr"
    with err.open("wb") as fd:
        proc=subprocess.Popen(cmd(binary,bios,diag,log)+["-accel","tcg"],stdout=subprocess.DEVNULL,stderr=fd)
        try:
            wait_for(lambda:diag.exists() and diag.read_bytes()==EXPECTED,proc)
            req(proc.poll() is None,"guest stopped")
        finally:stop(proc)
    logs=log.read_text(errors="replace");req("CRE_DESC_REFUSED_" not in logs,"guest refused")
    return {"pass":True,"witnessHex":diag.read_bytes().hex(),"guestSha256":sha(bios),"stderrSha256":sha(err),"processRetired":proc.poll() is not None}
def main():
    binary=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]);revision=sys.argv[3]
    r={"scope":"SYNTHETIC_INTERNAL_DESCRIPTOR_ONLY","sourceSha":revision,
       "qemuSha256":sha(binary),"actualDMA":False,"cryptoExecuted":False,"actualIRQ":False,
       "physicalParity":False,"targetBoardBoot":False,"qualification":"HOLD"}
    try:
        with tempfile.TemporaryDirectory(prefix="cre-desc-") as tmp:
            root=Path(tmp);r["qtest"]=qtest(binary,root);r["tcg"]=tcg(binary,root)
        if r["qtest"]["pass"] and r["tcg"]["pass"]:r["qualification"]="PASS_SCOPED_SYNTHETIC"
    except (OSError,ValueError,TypeError,TimeoutError,RuntimeError,subprocess.SubprocessError) as e:
        r["failureClass"]=type(e).__name__;r["failureDetail"]=str(e)[:120]
    out.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print(r["qualification"])
    return 0 if r["qualification"]=="PASS_SCOPED_SYNTHETIC" else 2
if __name__=="__main__":raise SystemExit(main())
