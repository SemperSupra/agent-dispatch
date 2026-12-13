"""Synthetic two-VM Ethernet medium intervention, with independent guest and capture evidence.
No vendor protocol, physical link model, external network, or CRE integration claim.
"""
import json
import pathlib
import queue
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from capture import read_capture, correlate
from vm import sha

ROLES = ("a", "b")
STAGES = (("baseline", True, 31), ("partition", False, 47),
          ("recovery", True, 63))

class Medium:
    def __init__(self):
        self.pairs = {r:socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM) for r in ROLES}
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.errors = queue.Queue()
        self.enabled = True
        self.stage = "startup"
        self.counts = {}
        self.threads = []

    def set_stage(self, stage, enabled):
        with self.lock:
            self.stage, self.enabled = stage, enabled
            self.counts[stage] = {r:{"forwarded":0,"dropped":0} for r in ROLES}
            return self.stage == stage and self.enabled is enabled

    def recv_exact(self, sock, size):
        data = bytearray()
        while len(data) < size and not self.stop.is_set():
            try:
                chunk = sock.recv(size-len(data))
            except socket.timeout:
                continue
            if not chunk:
                if data:
                    raise ValueError("partial frame at EOF")
                return None
            data.extend(chunk)
        return bytes(data) if len(data)==size else None

    def relay(self, role, peer):
        src, dst = self.pairs[role][0], self.pairs[peer][0]
        try:
            while not self.stop.is_set():
                header = self.recv_exact(src,4)
                if header is None:
                    return
                size, = struct.unpack("!I",header)
                if not 14 <= size <= 65536:
                    raise ValueError("frame length")
                frame = self.recv_exact(src,size)
                if frame is None:
                    return
                with self.lock:
                    counts = self.counts[self.stage][role]
                    if self.enabled:
                        dst.sendall(header+frame)
                        counts["forwarded"] += 1
                    else:
                        counts["dropped"] += 1
        except (OSError,ValueError) as e:
            if not self.stop.is_set():
                self.errors.put(type(e).__name__)

    def start(self):
        self.set_stage("startup",True)
        for h,g in self.pairs.values():
            h.settimeout(.5)
            g.close()
        for role,peer in (("a","b"),("b","a")):
            t=threading.Thread(target=self.relay,args=(role,peer),daemon=True)
            t.start()
            self.threads.append(t)

    def close(self):
        self.stop.set()
        for h,g in self.pairs.values():
            for s in (h,g):
                s.close()
        for t in self.threads:
            t.join(timeout=3)

def collect(proc, messages, log):
    with log.open("wb") as out:
        for line in iter(proc.stdout.readline,b""):
            out.write(line)
            out.flush()
            s=line.decode(errors="replace").strip()
            if s.startswith(("GUEST_READY ", "GUEST_STAGE ", "GUEST_SHUTDOWN ", "GUEST_FAIL ")):
                messages.put(s)

def await_line(messages, prefix, timeout):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        try:
            line=messages.get(timeout=max(.01,deadline-time.monotonic()))
        except queue.Empty:
            break
        if line.startswith("GUEST_FAIL "):
            raise RuntimeError(line)
        if line.startswith(prefix):
            return line
    raise TimeoutError(prefix)

def experiment(root,build):
    medium=Medium()
    procs={}; readers=[]; errors=[]; messages={r:queue.Queue() for r in ROLES}
    checks={}; timings={}
    try:
        for role,i in (("a",1),("b",2)):
            g=medium.pairs[role][1]
            err=(root/(role+".qemu")).open("wb"); errors.append(err)
            args=["qemu-system-x86_64","-no-user-config","-nodefaults","-machine","q35,accel=tcg",
                  "-m","512","-smp","1","-display","none","-monitor","none","-no-reboot",
                  "-kernel",str(build/"kernel"),"-initrd",str(build/"initramfs.gz"),
                  "-append","console=ttyS0 rdinit=/init quiet panic=1 net.ifnames=0 ipv6.disable=1 labmode=phased labrole="+role,
                  "-serial","stdio","-netdev","socket,id=link,fd="+str(g.fileno()),
                  "-device","virtio-net-pci,netdev=link,mac=02:00:00:00:00:0"+str(i),
                  "-object","filter-dump,id=cap,netdev=link,file="+str(root/(role+".pcap"))]
            p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,
                               pass_fds=(g.fileno(),))
            procs[role]=p
            t=threading.Thread(target=collect,args=(p,messages[role],root/(role+".serial")),daemon=True)
            t.start();readers.append(t)
        medium.start()
        checks["distinctProcesses"]=procs["a"].pid!=procs["b"].pid
        for role in ROLES:
            line=await_line(messages[role],"GUEST_READY role="+role,45)
            checks[role+"ReadyAndNoDefault"]=line.endswith("default_route=none")
        for stage,enabled,size in STAGES:
            checks[stage+"ActuatorAck"]=medium.set_stage(stage,enabled)
            start=time.monotonic()
            for role in ROLES:
                procs[role].stdin.write((stage+"\n").encode())
                procs[role].stdin.flush()
            for role in ROLES:
                line=await_line(messages[role],"GUEST_STAGE role="+role+" stage="+stage+" result=",20)
                print("PHASE_WITNESS",line,flush=True)
                checks[stage+role+"GuestOutcome"]=line.endswith("result="+("REACHABLE" if enabled else "UNREACHABLE"))
            timings[stage]=round((time.monotonic()-start)*1000)
            with medium.lock:
                for role in ROLES:
                    c=medium.counts[stage][role]
                    checks[stage+role+"MediumEffect"]=(c["forwarded"]>0 and c["dropped"]==0) if enabled else (c["dropped"]>0 and c["forwarded"]==0)
        # No data traffic after the recovery experiment. Stop the medium before
        # retirement so expected peer shutdown cannot be reported as a relay fault.
        checks["relayNoErrors"]=medium.errors.empty()
        medium.close()
        for role in ROLES:
            procs[role].stdin.write(b"retire\n")
            procs[role].stdin.flush()
        for role in ROLES:
            await_line(messages[role],"GUEST_SHUTDOWN role="+role,15)
            checks[role+"Retired"]=procs[role].wait(timeout=15)==0
    finally:
        medium.close()
        for p in procs.values():
            if p.poll() is None:
                p.kill();p.wait(timeout=5)
        for t in readers:t.join(timeout=3)
        for p in procs.values():
            p.stdin.close();p.stdout.close()
        for e in errors:e.close()
        if not checks.get("aRetired") or not checks.get("bRetired"):
            for role in ROLES:
                for ext in (".serial",".qemu"):
                    path=root/(role+ext)
                    if path.exists():print("PHASE_DIAGNOSTIC",role,ext,path.read_text(errors="replace")[-1400:])
    for stage,enabled,size in STAGES:
        captures={r:read_capture(root/(r+".pcap"),payload_size=size) for r in ROLES}
        if enabled:
            match=correlate(captures)
            for role in ROLES:
                checks[stage+role+"MatchedEcho"]=match[role+"MatchedEcho"]
        else:
            for role,peer in (("a","b"),("b","a")):
                emitted={e for e in captures[role] if e[0]==role and e[1]=="request"}
                checks[stage+role+"SourceOnly"]=bool(emitted) and not (emitted & captures[peer])
            checks["partitionNoCrossEndpointEvents"]=not (captures["a"] & captures["b"])
            checks["partitionNoEchoReplies"]=not any(e[1]=="reply" for c in captures.values() for e in c)
    print("PHASE_CHECKS",sum(checks.values()),len(checks),json.dumps(checks,sort_keys=True),flush=True)
    return checks,timings

def main():
    build=pathlib.Path(sys.argv[1]).resolve();out=pathlib.Path(sys.argv[2])
    rows=[];timings=[];error=None
    try:
        for _ in range(2):
            with tempfile.TemporaryDirectory(prefix="synthetic-medium-") as d:
                checks,elapsed=experiment(pathlib.Path(d),build)
                rows.append(checks);timings.append(elapsed)
    except Exception as e:
        error=type(e).__name__;print("PHASE_BLOCKED",error,str(e)[:200],flush=True)
    stable=len(rows)==2 and rows[0]==rows[1]
    result=dict(schema="public.two-vm-medium-intervention/v1",kernelSha256=sha(build/"kernel"),
                initramfsSha256=sha(build/"initramfs.gz"),repetitions=rows,phaseElapsedMs=timings,
                repeatable=stable,error=error,passedChecks=sum(sum(r.values()) for r in rows),
                executedChecks=sum(len(r) for r in rows),originalVendorFirmware=False,
                creProductAdapter=False,physicalInterop=False,rfPlcFidelity=False,
                scope="synthetic guest stage barriers; host relay intervention; endpoint captures")
    result["qualification"]="PASS" if stable and result["passedChecks"]==result["executedChecks"]==58 else "NOT_QUALIFIED"
    out.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print("MEDIUM_INTERVENTION",result["qualification"],result["passedChecks"],result["executedChecks"],"repeatable",stable,"phaseElapsedMs",json.dumps(timings))
    return 0 if result["qualification"]=="PASS" else 2

if __name__=="__main__":raise SystemExit(main())
