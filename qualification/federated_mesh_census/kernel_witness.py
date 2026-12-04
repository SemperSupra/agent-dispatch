#!/usr/bin/env python3
"""D0i: passive kernel socket inventory and namespace-local retirement.

No socket connections, payload reads, endpoint substitutes or trust changes.
All process and socket identities remain local to the disposable workcell.
The kernel table is an independent witness; bound is not protocol readiness.
"""
import collections,json,os,pathlib,re,signal,stat,subprocess,sys,tempfile,time,unittest
from endpoint_context import canonical_endpoint
P=pathlib.Path
FD=re.compile(r"socket:\[(\d+)\]$")
MAX_PROCS=128
MAX_FDS=256

def table(raw):
    rows={}
    lines=raw.splitlines()
    if not lines or "Inode" not in lines[0]:raise ValueError("unix table header")
    if len(lines)>4096:raise ValueError("unix table budget")
    for line in lines[1:]:
        a=line.split(maxsplit=7)
        if len(a)<7:raise ValueError("unix table row")
        inode=int(a[6])
        if inode in rows:raise ValueError("duplicate inode")
        rows[inode]={"type":int(a[4],16),"listen":bool(int(a[3],16)&0x10000),
                     "path":a[7] if len(a)==8 else None}
    return rows

def incarnation(p):
    # /proc stat comm may contain spaces and parentheses.
    raw=(p/"stat").read_text()
    tail=raw[raw.rfind(")")+2:].split()
    if len(tail)<20:raise ValueError("proc stat shape")
    return int(tail[19]),tail[0]

def snapshot(root,qemu,guest,endpoints):
    q=(root/qemu.lstrip("/")).stat()
    keys={};socks=set();unknown=0;foreign=0;skips=0
    before=table(P("/proc/net/unix").read_text())
    entries=sorted(p for p in P("/proc").iterdir() if p.name.isdecimal())
    if len(entries)>MAX_PROCS:raise ValueError("process budget")
    for p in entries:
        try:
            tick,state=incarnation(p)
            if state=="Z":continue
            exe=(p/"exe").stat()
            if (exe.st_dev,exe.st_ino)!=(q.st_dev,q.st_ino):continue
            args=(p/"cmdline").read_bytes().split(b"\0")
            if guest.encode() not in args:foreign+=1;continue
            handles=list((p/"fd").iterdir())
            if len(handles)>MAX_FDS:raise ValueError("fd budget")
            owned=set()
            for f in handles:
                try:m=FD.fullmatch(os.readlink(f))
                except FileNotFoundError:skips+=1;continue
                if m:owned.add(int(m[1]))
            if incarnation(p)[0]!=tick:unknown+=1;continue
            keys[(int(p.name),tick)]=owned;socks.update(owned)
        except (FileNotFoundError,ProcessLookupError):skips+=1
        except PermissionError:unknown+=1
    after=table(P("/proc/net/unix").read_text())
    stable={n:after[n] for n in socks&before.keys()&after.keys() if before[n]==after[n]}
    # Match the pathname only within guest root; do not infer equivalence from
    # a shared basename, socket type, or a stale directory entry.
    ccanon={q for p in endpoints if (q:=canonical_endpoint(root,p)) is not None}
    named={n:r for n,r in stable.items() if r["path"] and r["path"].startswith("/")}
    matching={n for n,r in named.items() if r["path"] in endpoints or
              (canon:=canonical_endpoint(root,r["path"])) is not None and canon in ccanon}
    return keys,stable,{"exactProviderProcesses":len(keys),"stableOwnedUnixSockets":len(stable),
            "stableOwnedNamedUnixSockets":len(named),
            "streamListeningSockets":sum(r["type"]==1 and r["listen"] for r in stable.values()),
            "datagramSockets":sum(r["type"]==2 for r in stable.values()),
            "consumerPathMatches":len(matching),
            "consumerStreamListenerMatches":sum(stable[n]["type"]==1 and stable[n]["listen"] for n in matching),
            "unreadableProcEntries":unknown,"foreignQemuArgv":foreign,"transientProcRaces":skips,
            "claim":"PASSIVE_KERNEL_OWNERSHIP_ONLY","serviceReadyVerified":False}

def repeat_facts(samples):
    if not samples:return {"samples":[],"stableProviderIncarnations":0,"stableSocketOwnershipPairs":0,"serviceReadyVerified":False}
    owner_sets=[{(key,ino) for key,fds in owners.items() for ino in fds if ino in sockets}
                for owners,sockets,_ in samples]
    return {"samples":[facts for _,_,facts in samples],
            "stableProviderIncarnations":len(set.intersection(*(set(owners) for owners,_,_ in samples))),
            "stableSocketOwnershipPairs":len(set.intersection(*owner_sets)),
            "serviceReadyVerified":False}

def namespace_children():
    # The helper is PID 1 of a fresh PID namespace and is the only supervisor.
    # Refuse to signal anything if this is not independently established.
    if os.getpid()!=1 or P("/proc/1/ns/pid").stat().st_ino!=P("/proc/self/ns/pid").stat().st_ino:
        raise ValueError("not namespace supervisor")
    rows={}
    for p in P("/proc").iterdir():
        if not p.name.isdecimal() or p.name=="1":continue
        try:rows[int(p.name)]=incarnation(p)
        except (FileNotFoundError,ProcessLookupError):continue
    if len(rows)>MAX_PROCS:raise ValueError("retirement process budget")
    return rows

def reap_all():
    while True:
        try:
            pid,_=os.waitpid(-1,os.WNOHANG)
            if pid==0:break
        except ChildProcessError:break

def retire(proc):
    if os.getpid()!=1:raise ValueError("retirement boundary")
    # Keep strace alive while ending guest descendants. Kill the tracer only
    # after the target retirement interval. Pidfds avoid PID-reuse races.
    phases=[]
    for sig in (signal.SIGTERM,signal.SIGKILL):
        rows=namespace_children();sent=0
        for pid,(tick,state) in rows.items():
            if pid==proc.pid or state=="Z":continue
            try:
                fd=os.pidfd_open(pid)
                try:
                    if incarnation(P("/proc")/str(pid))[0]!=tick:continue
                    signal.pidfd_send_signal(fd,sig);sent+=1
                finally:os.close(fd)
            except (FileNotFoundError,ProcessLookupError):continue
        until=time.monotonic()+1.0
        while time.monotonic()<until:
            if proc.poll() is not None:break
            time.sleep(.025)
        phases.append({"signal":sig.name,"signalled":sent})
        if proc.poll() is not None:break
    if proc.poll() is None:proc.kill();proc.wait(timeout=2)
    # A daemon may have reparented to PID1. Reap only after launcher wait.
    deadline=time.monotonic()+2
    while time.monotonic()<deadline:
        reap_all()
        rows=namespace_children()
        if not rows:break
        for pid,(tick,state) in rows.items():
            if state=="Z":continue
            try:
                fd=os.pidfd_open(pid)
                try:
                    if incarnation(P("/proc")/str(pid))[0]==tick:signal.pidfd_send_signal(fd,signal.SIGKILL)
                finally:os.close(fd)
            except (FileNotFoundError,ProcessLookupError):pass
        time.sleep(.025)
    reap_all();remaining=namespace_children()
    return {"namespaceSupervisorVerified":True,"phases":phases,"launcherReaped":proc.poll() is not None,
            "remainingNamespaceProcesses":len(remaining),"allNamespaceChildrenRetired":not remaining}

def observe(proc,root,qemu,guest,endpoints,duration,during=None):
    samples=[]
    started=time.monotonic()
    if namespace_children().get(proc.pid) is None and proc.poll() is None:raise ValueError("launcher outside namespace")
    during_facts={"executed":False,"availabilityAdmitted":False}
    active=False
    try:
        while time.monotonic()-started<duration and proc.poll() is None:
            time.sleep(.2)
            if proc.poll() is not None:break
            if time.monotonic()-started>=.5:
                samples.append(snapshot(root,qemu,guest,endpoints))
                if during is not None and len(samples)>=2:
                    from cohort_screen import availability
                    if availability(samples[-2:]) and proc.poll() is None:
                        prior=samples[-2:]
                        during_facts=during()
                        after=snapshot(root,qemu,guest,endpoints) if proc.poll() is None else None
                        during_facts.update(executed=True,availabilityAdmitted=True,
                            sameOwnershipAfter=bool(after and availability([prior[-1],after])))
                        break
        active=proc.poll() is None
    finally:
        retirement=retire(proc)
    return active,{"kernelSocketWitness":repeat_facts(samples[-2:]),"retirementWitness":retirement,"duringObservation":during_facts}

class Controls(unittest.TestCase):
    def test_table(self):
        r=table("Num RefCount Protocol Flags Type St Inode Path\n0: 2 0 00010000 0001 01 42 /tmp/fixture\n0: 2 0 00000000 0002 01 43 /tmp/other\n")
        self.assertTrue(r[42]["listen"]);self.assertEqual(r[43]["type"],2)
    def test_duplicate_inode_refused(self):
        with self.assertRaises(ValueError):table("Num RefCount Protocol Flags Type St Inode Path\n0: 2 0 0 1 1 42\n0: 2 0 0 1 1 42\n")
    def test_intersection(self):
        a={(12,1):{8,9}};b={(12,1):{9},(12,2):{8}}
        r=repeat_facts([(a,{8:{},9:{}},{}),(b,{8:{},9:{}},{})])
        self.assertEqual(r["stableProviderIncarnations"],1)
        self.assertEqual(r["stableSocketOwnershipPairs"],1)
        self.assertFalse(r["serviceReadyVerified"])
    def test_no_namespace_retirement(self):
        if os.getpid()!=1:
            with self.assertRaises(ValueError):namespace_children()
    def test_actual_kernel_socket_table(self):
        import socket
        with tempfile.TemporaryDirectory() as d:
            p=P(d)/"fixture"
            s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
            try:
                s.bind(str(p));s.listen(1)
                m=FD.fullmatch(os.readlink(P("/proc/self/fd")/str(s.fileno())))
                self.assertIsNotNone(m)
                r=table(P("/proc/net/unix").read_text())[int(m[1])]
                self.assertEqual(r["path"],str(p));self.assertTrue(r["listen"])
            finally:s.close()

if __name__=="__main__":unittest.main()
