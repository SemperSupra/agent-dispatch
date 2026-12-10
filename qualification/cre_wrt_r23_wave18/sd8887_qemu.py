#!/usr/bin/env python3
"""System-mode QEMU cross-check of original SD8887 startup operands.
A generic ARM board is a CPU execution donor only, not a radio or WRT board.
Execute exactly three validated instructions; never execute the attempted store.
Temporary public firmware bytes are not retained or uploaded.
"""
import hashlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

DONOR=Path("historical-sd8887/qualification/cre_wrt_r11/sd8887/segments.py")
PIN="dbf2532e6142b7670a9b1229fc409d99f6ed2bbe"
BLOB="d879165a5a25b40af849e68a764f4b2bffafb628"
QEMU="qemu-system-arm"
EXPECTED_ADDR=0x80002100
EXPECTED_VALUE=0xffffffff

def require(x,m):
    if not x: raise ValueError(m)

def load_donor():
    require(subprocess.check_output(["git","-C","historical-sd8887","rev-parse","HEAD"],text=True,timeout=10).strip()==PIN,"donor commit")
    src=DONOR.read_bytes()
    require(hashlib.sha1(("blob "+str(len(src))+"\0").encode()+src).hexdigest()==BLOB,"donor blob")
    sys.path.insert(0,str(DONOR.resolve().parent))
    import segments
    return segments

def region_image(records,normalized):
    rows=[]
    for a,data in records:
        if normalized and a>>28==10:
            require(a+len(data)<=0xb0000000,"tag crossing")
            a&=0x0fffffff
        require(data and a+len(data)<=1<<32,"load range")
        rows.append((a,bytes(data)))
    merged=[]
    for a,data in sorted(rows):
        if merged:
            end=merged[-1][0]+len(merged[-1][1])
            require(a>=end,"overlap")
            if a==end:
                merged[-1][1].extend(data);continue
        merged.append((a,bytearray(data)))
    require(merged and merged[0][0]==0 and len(merged[0][1])<=2_000_000,"low image")
    return bytes(merged[0][1])

def word(image,a):
    require(0<=a and a+4<=len(image),"uncovered image word")
    return struct.unpack_from("<I",image,a)[0]

def prove_slice(image):
    require(word(image,0)==0xe59ff01c,"vector LDR PC form")
    entry=word(image,0x24)
    require(entry%4==0 and 0<entry and entry+12<=len(image),"entry range")
    w=word(image,entry)
    require(w&0xfffff000==0xe59f0000,"unconditional PC-relative LDR r0")
    literal=entry+8+(w&4095)
    require(word(image,literal)==EXPECTED_ADDR,"literal destination")
    require(word(image,entry+4)==0xe3e01000,"MVN r1,#0")
    require(word(image,entry+8)==0xe5801000,"STR r1,[r0]")
    return entry,literal

class RSP:
    def __init__(self,sock): self.sock=sock
    def one(self):
        c=self.sock.recv(1)
        if not c:raise EOFError("RSP closed")
        return c
    def command(self,payload):
        raw=payload.encode("ascii")
        self.sock.sendall(b"$"+raw+b"#"+("%02x"%(sum(raw)&255)).encode())
        for _ in range(32):
            c=self.one()
            if c==b"+":break
            if c==b"-":raise ValueError("RSP NACK")
        else: raise ValueError("no packet ack")
        for _ in range(64):
            if self.one()==b"$":break
        else:raise ValueError("no packet")
        data=bytearray()
        for _ in range(16384):
            c=self.one()
            if c==b"#":break
            data.extend(c)
        else:raise ValueError("RSP packet bound")
        checksum=self.one()+self.one()
        require(checksum.lower()==("%02x"%(sum(data)&255)).encode(),"RSP checksum")
        self.sock.sendall(b"+")
        out=bytearray();i=0
        while i<len(data):
            c=data[i];i+=1
            if c==125:
                require(i<len(data),"escape");out.append(data[i]^32);i+=1
            elif c==42:
                require(out and i<len(data) and data[i]>=29,"RLE")
                out.extend([out[-1]]*(data[i]-29));i+=1
            else:out.append(c)
            require(len(out)<=32768,"decoded RSP packet bound")
        return out.decode("ascii")
    def regs(self):
        result=self.command("g")
        require(len(result)>=128,"short ARM g packet")
        return [int.from_bytes(bytes.fromhex(result[i:i+8]),"little") for i in range(0,128,8)]
    def read_word(self,addr,image):
        expected=word(image,addr)
        r=self.command("m%x,4"%addr)
        require(len(r)==8 and int.from_bytes(bytes.fromhex(r),"little")==expected,"image readback mismatch")
        return expected
    def step(self):
        r=self.command("s")
        require(r.startswith(("S05","T05")),"non-trap single-step stop")

def trial(image,entry,literal):
    with tempfile.TemporaryDirectory() as tmp:
        path=Path(tmp)/"ephemeral-image.bin";path.write_bytes(image)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0));port=listener.getsockname()[1]
        # QEMU vexpress.c at upstream v8.2.2 commit 11aa0b1f:
        # -bios initializes flash0 at 0x40000000; its alias is at zero.
        args=[QEMU,"-M","vexpress-a9,audiodev=noaudio","-cpu","cortex-a9","-smp","1","-m","256",
            "-nodefaults","-display","none","-monitor","none","-serial","null","-nic","none",
            "-audiodev","none,id=noaudio","-S","-gdb","tcp:127.0.0.1:%d"%port,
            "-bios",str(path)]
        with tempfile.TemporaryFile() as err:
            proc=subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=err)
            try:
                until=time.monotonic()+12
                while True:
                    if proc.poll() is not None:
                        err.seek(0)
                        detail=err.read(4096).decode("utf-8","replace").replace(str(tmp),"<ephemeral>")
                        raise RuntimeError("QEMU startup failed: "+str(proc.returncode)+" "+detail[-180:])
                    try: sock=socket.create_connection(("127.0.0.1",port),timeout=1);break
                    except OSError:
                        if time.monotonic()>until:raise TimeoutError("loopback GDB unavailable")
                        time.sleep(.1)
                with sock:
                    sock.settimeout(8); g=RSP(sock)
                    for a in (0,0x24,entry,entry+4,entry+8,literal):g.read_word(a,image)
                    pcs=[]
                    # No continue command, no guest memory writes via GDB.
                    # Before every step, exact PC and instruction are admitted.
                    for current,nxt in ((0,entry),(entry,entry+4),(entry+4,entry+8)):
                        require(g.regs()[15]==current,"unexpected pre-step PC")
                        g.read_word(current,image);pcs.append(hex(current))
                        g.step()
                        require(g.regs()[15]==nxt,"unexpected successor PC")
                    regs=g.regs()
                    require(regs[0]==EXPECTED_ADDR and regs[1]==EXPECTED_VALUE,"operand witness mismatch")
                    require(regs[15]==entry+8,"store frontier PC")
                    g.read_word(entry+8,image)
                    return {"stepped_pcs":pcs,"stop_pc":hex(regs[15]),
                        "r0_destination":hex(regs[0]),"r1_store_value":hex(regs[1]),
                        "store_executed":False,"instruction_and_literal_readback":True}
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)

def main():
    report={"schema":"rdte.sd8887.qemu-system-prestore/1","verdict":"NOT_RUN","cases":[],
      "board":"QEMU vexpress-a9 Cortex-A9 CPU donor, not target board","claim_ceiling":"ORIGINAL_THREE_INSTRUCTION_CROSS_ENGINE_WITNESS",
      "peripheral_identity_proven":False,"native_boot":False,"firmware_replaced":False,
      "physical_access":False,"full_cre":False,"store_admitted":False}
    try:
        l=load_donor()
        report["qemu_version"]=subprocess.check_output([QEMU,"--version"],text=True,timeout=8).splitlines()[0]
        for label,commit,size,digest,nloads,nsplits in l.SOURCES:
            _,data=l.obtain(commit,size,digest)
            groups,splits,counts=l.parse(data)
            require(counts[1]==nloads and len(splits)==nsplits and len(groups)==nsplits+1,"source framing")
            for i,records in enumerate(groups):
                normalized=records[0][0]>>28==10
                image=region_image(records,normalized)
                entry,literal=prove_slice(image)
                first=trial(image,entry,literal)
                second=trial(image,entry,literal)
                require(first==second,"replication disagreement")
                report["cases"].append({"version":label,"source_commit":commit,"sha256":digest,"group":i,
                    "normalized":normalized,"literal_address":hex(literal),"low_sha256":hashlib.sha256(image).hexdigest(),
                    "replicates":2,"observed":first})
        require(len(report["cases"])==5,"case count")
        report["verdict"]="PASS_QEMU_SYSTEM_ORIGINAL_PRESTORE"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:250]}
    out=Path("out-sd8887-qemu");out.mkdir(exist_ok=True)
    (out/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True))
    return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__": raise SystemExit(main())
