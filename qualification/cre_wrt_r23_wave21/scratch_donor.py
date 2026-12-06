#!/usr/bin/env python3
"""Bounded original-code scratch execution in a disposable QEMU CPU donor.
Derived from public Wave20 slice_donor.py blob 3838f6574c7da7a94c4ef9be4e1526c956e643e6.
Only explicit fixture GPRs and fixed synthetic scratch RAM may be initialized.
All expected PCs, code reads and scratch effects must be checked.
"""
import hashlib
import importlib.util
from pathlib import Path
import socket
import subprocess
import tempfile
import time

QEMU="qemu-system-arm"
QPIN="c64f6938dd41b7e3b9e89642ba5eb4155e4b47b0"
QPATH="qualification/cre_wrt_r23_wave18/sd8887_qemu.py"
QBLOB="997c24a0e34b3ccabd41c63dd2150d03039f894c"
LPIN="ec8a52393b25b15e407d9f667fb4fd2f974ebf58"
LPATH="qualification/cre_wrt_r23_wave17/lineage.py"
LBLOB="7addf8e7b2e36a06a1119b49f2b9bb821b7b73da"

def require(ok,msg):
    if not ok: raise ValueError(msg)

def module(root,path,pin,blob,name):
    require(subprocess.check_output(["git","-C",root,"rev-parse","HEAD"],text=True,timeout=10).strip()==pin,"donor commit")
    p=Path(root)/path;src=p.read_bytes()
    require(hashlib.sha1(("blob "+str(len(src))+"\0").encode()+src).hexdigest()==blob,"donor blob")
    spec=importlib.util.spec_from_file_location(name,p)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

def qemu_donor():
    return module("historical-qemu",QPATH,QPIN,QBLOB,"qemu_donor")

def lineage_donor():
    return module("historical-lineage",LPATH,LPIN,LBLOB,"lineage_donor")

def fixture(seed,start):
    return [(seed+17*i)&0xffffffff for i in range(13)]+[0x60010f00,0x60012000,start]

def run_slice(q,image,initial,path,readbacks,before):
    require(isinstance(before,bytes) and len(before)==512,"scratch fixture shape")
    base=0x60010000
    def scratch_read(g):
        a=g.command("m%x,100"%base);b=g.command("m%x,100"%(base+256))
        require(len(a)==len(b)==512,"scratch readback length")
        return bytes.fromhex(a+b)
    require(len(path)>=2 and len(path)<=16 and initial[15]==path[0],"invalid bounded path")
    require(all(a%4==0 and 0<=a and a+4<=len(image) for a in path+list(readbacks)),"uncovered observation")
    require(len(initial)==16 and all(type(x) is int and 0<=x<1<<32 for x in initial),"invalid fixture")
    with tempfile.TemporaryDirectory() as tmp:
        img=Path(tmp)/"ephemeral-image.bin";img.write_bytes(image)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0));port=listener.getsockname()[1]
        args=[QEMU,"-M","vexpress-a9,audiodev=noaudio","-cpu","cortex-a9","-smp","1","-m","256",
            "-nodefaults","-display","none","-monitor","none","-serial","null","-nic","none",
            "-audiodev","none,id=noaudio","-S","-gdb","tcp:127.0.0.1:%d"%port,"-bios",str(img)]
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
                    for a in sorted(set(path+list(readbacks))):g.read_word(a,image)
                    for i in (0,256):
                        require(g.command("M%x,100:%s"%(base+i,before[i:i+256].hex()))=="OK","scratch fixture write")
                    require(scratch_read(g)==before,"scratch initialization readback")
                    old=g.command("g");require(len(old)>=128,"short initial register packet")
                    payload=b"".join(x.to_bytes(4,"little") for x in initial).hex()+old[128:]
                    require(g.command("G"+payload)=="OK","fixture GPR set")
                    require(g.regs()==initial,"fixture GPR readback")
                    for pc,nxt in zip(path,path[1:]):
                        require(g.regs()[15]==pc,"unexpected pre-step PC "+hex(pc))
                        g.read_word(pc,image)
                        g.step()
                        require(g.regs()[15]==nxt,"unexpected successor "+hex(pc))
                    r=g.regs()
                    for a in sorted(set(path+list(readbacks))):g.read_word(a,image)
                    return r,scratch_read(g)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
