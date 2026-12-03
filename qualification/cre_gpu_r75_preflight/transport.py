#!/usr/bin/env python3
"""R75 transport-only preflight on accepted R72; not native context admission.
Capture original socket bytes and supervisor observation order, not device time.
Linux AF_UNIX, owned paused child, finite synthetic read/empty-IRQ stimuli.
"""
import base64
import hashlib
import json
import os
import pathlib
import re
import selectors
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

OUT=pathlib.Path("evidence").resolve()
EXE=pathlib.Path("qemu").resolve()
SHA="754a38ca0eb2fb05ba4c5b9c3d605ecf1dc070876853972438fafe81afcf0967"
BASE=0x57000000
MAX_BYTES=4*1024*1024
MAX_LINE=128*1024
MAX_RECORDS=8192

def need(ok,why):
    if not ok: raise RuntimeError(str(why))
def digest(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):h.update(b)
    return h.hexdigest()
def proc_identity(pid):
    raw=pathlib.Path(f"/proc/{pid}/stat").read_text()
    fields=raw[raw.rfind(")")+2:].split()
    need(len(fields)>19,"proc stat")
    st=os.stat(f"/proc/{pid}/exe")
    return {"pid":pid,"start_ticks":int(fields[19]),"exe_dev":st.st_dev,
            "exe_ino":st.st_ino,"exe_sha256":digest(f"/proc/{pid}/exe")}

class Tape:
    def __init__(self):
        self.rows=[];self.nbytes=0;self.t0=time.monotonic_ns()
    def event(self,kind,**data):
        need(len(self.rows)<MAX_RECORDS,"record bound")
        self.rows.append({"seq":len(self.rows),"ns":time.monotonic_ns()-self.t0,
                          "kind":kind,**data})
    def wire(self,role,direction,b):
        self.nbytes+=len(b)
        need(self.nbytes<=MAX_BYTES,"byte bound")
        self.event("wire",role=role,direction=direction,
                   bytes_b64=base64.b64encode(b).decode("ascii"))

class Wire:
    def __init__(self,role,sock,tape):
        self.role=role;self.s=sock;self.t=tape
        self.buf=bytearray();self.eof=False
    def send(self,b):
        need(not self.eof and len(b)<=MAX_LINE and b.endswith(b"\n"),"send bounds")
        # Record successful individual sends; failure means unsealed capture.
        offset=0
        while offset<len(b):
            n=self.s.send(b[offset:])
            need(n>0,"send zero")
            self.t.wire(self.role,"tx",b[offset:offset+n]);offset+=n
    def read_more(self):
        try:
            b=self.s.recv(4096)
        except OSError as exc:
            self.t.event("receive_error",role=self.role,errno=exc.errno)
            raise
        if not b:
            need(not self.eof,"duplicate EOF")
            self.eof=True;self.t.event("eof",role=self.role)
            return
        self.t.wire(self.role,"rx",b);self.buf.extend(b)
        need(len(self.buf)<=MAX_LINE,"receive buffer bound")
    def line(self):
        while b"\n" not in self.buf:
            need(not self.eof,"premature EOF")
            self.read_more()
        j=self.buf.index(b"\n")+1
        b=bytes(self.buf[:j]);del self.buf[:j]
        need(len(b)<=MAX_LINE,"line bound")
        return b

class Trial:
    def __init__(self,label):
        self.label=label;self.t=Tape();self.qid=0
        self.qevents=[];self.irq=[];self.facts={}
        self.p=None;self.wires={};self.closed=False;self.failure=None
    def start(self,root):
        self.paths={role:root/(role+".sock") for role in ("qmp","qtest")}
        self.argv=[str(EXE),"-M","tegrax1","-m","1024","-audio","driver=none",
            "-nodefaults","-display","none","-serial","none","-monitor","none","-S",
            "-global","driver=tegra.gpu,property=cre-r70-empty-runlist,value=on",
            "-qmp","unix:"+str(self.paths["qmp"])+",server=on,wait=off",
            "-qtest","unix:"+str(self.paths["qtest"])+",server=on,wait=off"]
        self.err=(OUT/(self.label+".stderr")).open("wb")
        self.p=subprocess.Popen(self.argv,stdin=subprocess.DEVNULL,stdout=self.err,stderr=self.err)
        self.t.event("spawn",pid=self.p.pid,argv=self.argv)
        self.ident=proc_identity(self.p.pid)
        need(self.ident["exe_sha256"]==SHA,"executed identity")
        self.t.event("process_identity",**self.ident)
        deadline=time.monotonic()+10
        while not all(p.exists() for p in self.paths.values()):
            need(self.p.poll() is None and time.monotonic()<deadline,"socket startup")
            time.sleep(.025)
        for role,path in self.paths.items():
            st=path.lstat()
            need(stat.S_ISSOCK(st.st_mode) and st.st_uid==os.getuid(),"endpoint ownership")
            s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(8)
            s.connect(str(path))
            pid,uid,gid=struct.unpack("3i",s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            need(pid==self.p.pid and uid==os.getuid(),"foreign socket peer")
            need(proc_identity(pid)==self.ident,"process lifetime changed")
            self.t.event("peer",role=role,pid=pid,uid=uid,gid=gid,
                         socket_dev=st.st_dev,socket_ino=st.st_ino)
            self.wires[role]=Wire(role,s,self.t)
        greeting=json.loads(self.wires["qmp"].line())
        need("QMP" in greeting,"QMP greeting")
        self.qmp("qmp_capabilities")
        self.pause()
    def qmp(self,op,args=None):
        self.qid+=1;ident="m"+str(self.qid)
        obj={"execute":op,"id":ident}
        if args is not None:obj["arguments"]=args
        self.wires["qmp"].send((json.dumps(obj,separators=(",",":"))+"\n").encode())
        for _ in range(128):
            v=json.loads(self.wires["qmp"].line())
            if "event" in v:
                need("id" not in v and "return" not in v and "error" not in v,"bad event")
                self.qevents.append(v);continue
            need(v.get("id")==ident and "return" in v and "error" not in v,("reply",v))
            return v["return"]
        raise RuntimeError("QMP event budget")
    def pause(self):
        v=self.qmp("query-status")
        need(v.get("running") is False,"unexpected CPU running")
        return v
    def qtest(self,c):
        self.wires["qtest"].send((c+"\n").encode("ascii"))
        for _ in range(128):
            s=self.wires["qtest"].line().decode("ascii").strip()
            m=re.fullmatch(r"IRQ (raise|lower) (\d+)",s)
            if m:
                self.irq.append([m[1],int(m[2])]);continue
            need(s=="OK" or re.fullmatch(r"OK 0x[0-9a-fA-F]+",s),("qtest",c,s))
            return s
        raise RuntimeError("QTest event budget")
    def rd(self,offset):
        return int(self.qtest("readl %#x"%(BASE+offset)).split()[1],16)
    def wr(self,offset,value):
        need(self.qtest("writel %#x %#x"%(BASE+offset,value))=="OK","write reply")
    def find_gpu(self):
        todo=["/machine"];seen=set()
        while todo and len(seen)<1500:
            path=todo.pop(0)
            if path in seen:continue
            seen.add(path);found=[]
            for prop in self.qmp("qom-list",{"path":path}):
                typ=prop["type"]
                if typ.startswith("child<") and typ.endswith(">"):
                    child=path.rstrip("/")+"/"+prop["name"]
                    if typ=="child<tegra.gpu>":found.append(child)
                    todo.append(child)
            if found:
                need(len(found)==1,"GPU ambiguity")
                return found[0]
        raise RuntimeError("GPU not found")
    def snapshots(self):
        return {"runlist":self.rd(0x2a00),"fifo":self.rd(0x2100),
                "mc":self.rd(0x100),"engine":self.rd(0x2284)}
    def exercise(self):
        gpu=self.find_gpu()
        need(self.qmp("qom-get",{"path":gpu,"property":"cre-r70-empty-runlist"}) is True,"R70 opt-in")
        need(self.qmp("qom-get",{"path":gpu,"property":"cre-r72-runlist-page"})==0,"R72 page must be disabled")
        # The candidate R74 property must not exist in this accepted R72 binary.
        props=self.qmp("qom-list",{"path":gpu})
        need(not any(x["name"]=="cre-r74-channel-state" for x in props),"unexpected R74 property")
        need(self.qtest("irq_intercept_out "+gpu+" sysbus-irq")=="OK","intercept")
        need(self.rd(0)==0x12b000a1,"BOOT0")
        before=self.snapshots();need(all(v==0 for v in before.values()),before)
        self.wr(0x140,1);self.wr(0x640,0x100);self.wr(0x2140,0x40000000)
        self.wr(0x2274,0)
        pending=self.snapshots()
        need(pending=={"runlist":1,"fifo":0x40000000,"mc":0x100,"engine":0},pending)
        need(self.irq==[["raise",0]],self.irq)
        self.wr(0x2a00,1);intermediate=self.snapshots()
        need(intermediate=={"runlist":0,"fifo":0x40000000,"mc":0x100,"engine":0},intermediate)
        self.wr(0x2100,0x40000000);after=self.snapshots()
        need(all(v==0 for v in after.values()),after)
        need(self.irq==[["raise",0],["lower",0]],self.irq)
        self.pause()
        self.qmp("system_reset")
        # Require observed RESET before any post-reset QTest request.
        self.pause()
        for _ in range(8):
            if any(e.get("event")=="RESET" for e in self.qevents):break
            self.pause()
        need(any(e.get("event")=="RESET" for e in self.qevents),"missing reset event")
        reset=self.snapshots();need(all(v==0 for v in reset.values()),reset)
        self.pause()
        need(proc_identity(self.p.pid)==self.ident,"lifetime changed before terminal")
        self.facts={"gpu_path":gpu,"before":before,"pending":pending,"intermediate":intermediate,
                    "after":after,"after_reset":reset,"irq_before_terminal":list(self.irq),
                    "r70_enabled":True,"r72_page":0,"r74_property_present":False}
    def finish(self,kill=False):
        if kill:
            self.t.event("requested_fault",fault="owned_child_sigkill")
            self.p.kill()
        else:
            # Qualified target: explicit supervisor-controlled closure of
            # both fully acknowledged streams BEFORE terminating the child.
            # QMP quit itself reset the QMP peer in the prior experiment.
            # Do not convert a socket reset to EOF, or claim QMP SHUTDOWN.
            for role in ("qtest","qmp"):
                w=self.wires[role]
                need(not w.buf and not w.eof,"pending bytes before half-close")
                w.s.shutdown(socket.SHUT_WR)
                self.t.event("half_close",role=role,direction="tx")
                while not w.eof:
                    w.read_more()
                    while b"\n" in w.buf:
                        raw=w.line()
                        if role=="qmp":
                            v=json.loads(raw)
                            need("event" in v and "id" not in v,("terminal qmp",v))
                            self.qevents.append(v)
                        else:
                            m=re.fullmatch(rb"IRQ (raise|lower) (\d+)\r?\n",raw)
                            need(m is not None,("QTest after half-close",raw))
                            self.irq.append([m[1].decode(),int(m[2])])
                need(not w.buf,"partial transport tail")
                if role=="qtest":self.pause()
            need(proc_identity(self.p.pid)==self.ident,"child identity changed")
            self.t.event("supervisor_signal",signal="SIGTERM",after_both_eof=True)
            self.p.terminate()
        # Preserve any queued terminal bytes and EOF on both sockets.
        deadline=time.monotonic()+10
        with selectors.DefaultSelector() as sel:
            for role,w in self.wires.items():
                if not w.eof:sel.register(w.s,selectors.EVENT_READ,role)
            while sel.get_map():
                need(time.monotonic()<deadline,"terminal drain timeout")
                for key,_ in sel.select(timeout=.2):
                    w=self.wires[key.data];w.read_more()
                    if w.eof:sel.unregister(w.s)
                    while b"\n" in w.buf:
                        raw=w.line()
                        if w.role=="qmp":
                            v=json.loads(raw);need("event" in v and "id" not in v,("terminal qmp",v))
                            self.qevents.append(v)
                        else:
                            m=re.fullmatch(rb"IRQ (raise|lower) (\d+)\r?\n",raw)
                            need(m is not None,("terminal qtest",raw))
                            self.irq.append([m[1].decode(),int(m[2])])
            need(all(w.eof and not w.buf for w in self.wires.values()),"partial frame")
        rc=self.p.wait(timeout=5);self.t.event("exit",returncode=rc)
        need(self.irq==[["raise",0],["lower",0]],("extra IRQ",self.irq))
        if kill:need(rc!=0,"fault did not fail")
        else:
            need(rc==0,"unclean exit")
            need(all(w.eof for w in self.wires.values()),"missing observed EOF")
        self.closed=True
    def cleanup(self):
        for w in self.wires.values():w.s.close()
        if self.p is not None:
            if self.p.poll() is None:
                try:self.p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.t.event("cleanup_intervention",signal="SIGKILL")
                    self.p.kill();self.p.wait(timeout=5)
            if not any(x["kind"]=="exit" for x in self.t.rows):
                self.t.event("exit",returncode=self.p.returncode)
        if hasattr(self,"err"):self.err.close()
    def execute(self,kill):
        with tempfile.TemporaryDirectory(prefix="cre-r75-",dir="/tmp") as name:
            root=pathlib.Path(name)
            need(stat.S_IMODE(root.stat().st_mode)==0o700,"private scratch")
            try:
                self.start(root);self.exercise();self.finish(kill)
            except Exception as x:self.failure=repr(x)
            finally:self.cleanup()
        tape=(json.dumps(self.t.rows,sort_keys=True,separators=(",",":"))+"\n").encode()
        (OUT/(self.label+".tape.json")).write_bytes(tape)
        rc=self.p.returncode if self.p is not None else None
        return {"label":self.label,"returncode":rc,"closed":self.closed,"failure":self.failure,
                "facts":self.facts,"qmp_events":self.qevents,"irq":self.irq,
                "raw_tape_sha256":hashlib.sha256(tape).hexdigest(),
                "custody_seal":hashlib.sha256(tape).hexdigest() if self.closed and rc==0 and self.failure is None else None,
                "records":len(self.t.rows),"wire_bytes":self.t.nbytes,
                "terminal_protocol":"owned_child_sigkill" if kill else "acknowledged_dual_halfclose_then_sigterm",
                "classification":"PASS" if self.closed and rc==0 and self.failure is None else "FAIL" if self.closed and rc!=0 and self.failure is None else "UNKNOWN"}

def replay_structure(rows):
    """Independent structural holdout: frame reconstruction, not full R75 validator."""
    need([r["seq"] for r in rows]==list(range(len(rows))),"sequence")
    need(all(a["ns"]<=b["ns"] for a,b in zip(rows,rows[1:])),"observation order")
    peers={};eofs=set();halfclosed=set();buf={};inflight=None;requests=set();events=[];irq=[]
    spawned=None;ident=None;exit_rc=None;greet=False;signal_seen=False;reset_wait=False
    for r in rows:
        k=r["kind"]
        need(exit_rc is None,"record after exit")
        if k=="spawn":
            need(spawned is None,"duplicate spawn");spawned=r["pid"]
        elif k=="process_identity":
            need(ident is None and r["pid"]==spawned and r["exe_sha256"]==SHA,"identity");ident=r
        elif k=="peer":
            role=r["role"];need(ident is not None and role not in peers and r["pid"]==spawned,"peer binding");peers[role]=r
        elif k=="wire":
            role=r["role"];d=r["direction"]
            need(role in peers and role not in eofs and d in ("tx","rx") and not (d=="tx" and role in halfclosed),"wire after closure or foreign role")
            key=(role,d);b=buf.get(key,b"")+base64.b64decode(r["bytes_b64"],validate=True)
            while b"\n" in b:
                line,b=b.split(b"\n",1)
                if role=="qmp":
                    obj=json.loads(line)
                    if d=="tx":
                        q=obj["id"];need(inflight is None and q not in requests,"overlap/reused id");requests.add(q);inflight=(role,q,obj["execute"])
                        if obj["execute"]=="system_reset":reset_wait=True
                    elif "QMP" in obj:
                        need(not greet and inflight is None,"greeting");greet=True
                    elif "event" in obj:
                        events.append(obj["event"])
                        if obj["event"]=="RESET":reset_wait=False
                    else:
                        need(inflight is not None and inflight[:2]==(role,obj.get("id")) and "return" in obj and "error" not in obj,"QMP correlation");inflight=None
                elif d=="tx":
                    need(inflight is None and not reset_wait,"overlap or reset not observed");inflight=(role,None,line.decode())
                else:
                    m=re.fullmatch(rb"IRQ (raise|lower) (\d+)\r?",line)
                    if m:irq.append([m[1].decode(),int(m[2])])
                    else:
                        need(inflight is not None and inflight[0]==role and re.fullmatch(rb"OK(?: 0x[0-9a-fA-F]+)?\r?",line),"QTest correlation");inflight=None
            need(len(b)<=MAX_LINE,"partial bound");buf[key]=b
        elif k=="half_close":
            role=r["role"];need(role in ("qtest","qmp") and role in peers and role not in eofs|halfclosed and inflight is None and not any(buf.values()) and r["direction"]=="tx","invalid half-close")
            halfclosed.add(role)
        elif k=="eof":
            role=r["role"];need(role in peers and role not in eofs and not buf.get((role,"rx")) and not buf.get((role,"tx")),"EOF integrity");eofs.add(role)
        elif k=="supervisor_signal":
            need(not signal_seen and eofs==halfclosed=={"qmp","qtest"} and inflight is None and r["signal"]=="SIGTERM" and r["after_both_eof"] is True,"signal before closure")
            signal_seen=True
        elif k=="exit":
            need(exit_rc is None and eofs=={"qmp","qtest"} and inflight is None and not any(buf.values()),"terminal integrity")
            exit_rc=r["returncode"]
        elif k=="requested_fault":need(spawned is not None,"fault before child")
        else:raise RuntimeError("unknown record")
    need(greet and set(peers)==eofs=={"qmp","qtest"} and exit_rc is not None,"incomplete capture")
    need("RESET" in events and irq==[["raise",0],["lower",0]],"effect evidence")
    if exit_rc==0:need(signal_seen and halfclosed=={"qmp","qtest"},"controlled closure and exit")
    return {"exit":exit_rc,"requests":len(requests),"events":events,"irq":irq}

def main():
    OUT.mkdir(exist_ok=True)
    need(digest(EXE)==SHA,"binary pin")
    rows=[Trial("clean").execute(False),Trial("killed").execute(True)]
    # Retain failure as data and do not synthesize missing evidence.
    (OUT/"receipt.json").write_text(json.dumps({"schema":"cre.gpu.r75.predecessor-transport/1",
        "binary_sha256":SHA,"scope":"accepted R72 binary; R70 empty interrupt only; controlled dual half-close then SIGTERM; no QMP quit closure claim; no R74 or RAMFC",
        "rows":rows,"native_r75":"NOT_RUN","active_r74_r72_composition":"UNKNOWN",
        "physical_equivalence":False},sort_keys=True,indent=2)+"\n")
    need(rows[0]["classification"]=="PASS" and rows[1]["classification"]=="FAIL",rows)
    need(rows[1]["custody_seal"] is None,"fault sealed")
    tapes=[json.loads((OUT/(r["label"]+".tape.json")).read_text()) for r in rows]
    checks=[replay_structure(x) for x in tapes]
    # Two holdouts with internally renumbered rows; do not rely only on a digest.
    def refuse(t):
        try:replay_structure(t)
        except (ValueError,RuntimeError,KeyError,TypeError):return True
        return False
    a=[dict(x) for x in tapes[0] if not (x["kind"]=="eof" and x["role"]=="qtest")]
    for i,x in enumerate(a):x["seq"]=i
    b=[dict(x) for x in tapes[0]]
    first=next(x for x in b if x["kind"]=="peer")
    first["pid"]+=1
    need(refuse(a) and refuse(b),"holdout accepted")
    (OUT/"replay.json").write_text(json.dumps({"replay":checks,"holdouts":{"missing_qtest_eof":True,"foreign_peer":True}},sort_keys=True,indent=2)+"\n")
    print("R75_PREFLIGHT",json.dumps({"rows":[{k:r[k] for k in ("label","classification","records","wire_bytes","returncode","custody_seal")} for r in rows],"holdouts":2},sort_keys=True))
if __name__=="__main__":main()
