#!/usr/bin/env python3
"""Conventional shared-memory substrate DOE, not a native service substitute.

Only an empty standard directory in the isolated guest device tmpfs is
provided. Original binaries create their own objects. No trust/config data,
replies, branch forcing, raw object names, or payloads are exported.
"""
import collections,errno,json,mmap,os,pathlib,random,re,stat,tempfile,time,unittest
from native_probe import drop_and_chroot
from ipc_witness import host_connects
from provider_diagnostics import GUEST
from logging_doe import verify_mount
from kernel_witness import snapshot,repeat_facts,retire

P=pathlib.Path
PREFIX="/dev/shm"
OPS={"open","openat","mkdir","mkdirat","access","faccessat","faccessat2","stat","newfstatat","unlink","unlinkat","link","linkat","rename","renameat"}
ERR={"ENOENT","EACCES","EPERM","EROFS","EEXIST","ENOSPC","EINVAL","ENOTDIR","ENOMEM","EBADF"}
ERRNUM={"2":"ENOENT","13":"EACCES","1":"EPERM","30":"EROFS","17":"EEXIST","28":"ENOSPC","22":"EINVAL","20":"ENOTDIR","12":"ENOMEM","9":"EBADF"}
HOST=re.compile(r"^\s*(\d+)\s+([a-zA-Z0-9_]+)\((.*)\)\s+=\s+(-?\d+)(?:\s+([A-Z][A-Z0-9_]+))?")
QUOTED=re.compile(r'"(/[^"\\]{1,2048})"')
def schedule(target):
    a=[False,True];random.Random(107+int(target)).shuffle(a)
    return [{"block":b,"runtime":"PRESENT_RW","tmpPresent":True,"providerPresent":False,
             "loggingPresent":True,"shmPresent":x}
            for b,order in ((1,a),(2,list(reversed(a)))) for x in order]
def under(path):
    return (path==PREFIX or path.startswith(PREFIX+"/")) and not any(x in (".","..") for x in path.split("/"))
def install(root,present,uid,gid,cap):
    # Reuse exact namespace-/dev-tmpfs admission BEFORE installing receiver.
    verify_mount(root)
    path=root/"dev/shm"
    if path.exists() or path.is_symlink():raise ValueError("unexpected existing shm")
    if present:
        path.mkdir(mode=0o1777);path.chmod(0o1777)
        if path.stat().st_dev!=(root/"dev").stat().st_dev:raise ValueError("mount escape")
    pid=os.fork()
    if pid==0:
        code=99
        try:
            drop_and_chroot(root,uid,gid,cap)
            f=PREFIX+"/.cre-shm-probe"
            fd=os.open(f,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            try:
                os.ftruncate(fd,4096)
                with mmap.mmap(fd,4096,flags=mmap.MAP_SHARED,prot=mmap.PROT_READ|mmap.PROT_WRITE) as mm:
                    mm[:4]=b"TEST";mm.flush()
                if os.pread(fd,4,0)!=b"TEST":raise ValueError("mapping readback")
                code=0
            finally:
                os.close(fd);os.unlink(f)
        except OSError as e:code=2 if e.errno==errno.ENOENT else 98
        except BaseException:code=99
        os._exit(code)
    _,status=os.waitpid(pid,0)
    actual={0:"MAPPED_WRITE_READBACK",2:"ENOENT"}.get(os.waitstatus_to_exitcode(status),"REFUSED")
    if actual!=("MAPPED_WRITE_READBACK" if present else "ENOENT"):raise ValueError("shm probe")
    if present and any(path.iterdir()):raise ValueError("probe residue")
    return {"present":present,"sameUidProbe":actual,"initiallyEmpty":True,"noFabricatedState":True}
def facts(guest,host,exe):
    pid,_,scope=host_connects(host,exe)
    hc=collections.Counter();gc=collections.Counter();foreign=0;gap=0
    for line in host.splitlines():
        if "<unfinished ...>" in line or "resumed>" in line:
            if PREFIX in line:gap+=1
            continue
        m=HOST.match(line)
        if not m or m[2] not in OPS or not any(under(p) for p in QUOTED.findall(m[3])):continue
        if int(m[1])!=pid:foreign+=1;continue
        state="SUCCESS" if int(m[4])>=0 else m[5] if m[5] in ERR else "OTHER_FAILURE"
        hc[(m[2],state)]+=1
    for line in guest.splitlines():
        m=GUEST.match(line)
        if not m or m[1] not in OPS or not any(under(p) for p in QUOTED.findall(m[2])):continue
        state="SUCCESS" if int(m[3])>=0 else ERRNUM.get(m[4],"OTHER_FAILURE")
        gc[(m[1],state)]+=1
    def rows(c):return [{"operation":op,"result":st,"count":n} for (op,st),n in sorted(c.items())]
    return {"targetExecObserved":scope["targetExecObserved"],"hostOperations":rows(hc),"guestOperations":rows(gc),
            "foreignHostPathEvents":foreign,"pathTraceGaps":gap,"claim":"BOUNDED_PATH_FAMILY_WITNESS",
            "causalDependencyVerified":False}
def inventory(root):
    p=root/"dev/shm";counts=collections.Counter()
    if p.is_symlink():raise ValueError("unexpected symlink")
    if not p.exists():return {"presentAfter":False,"objectKinds":{}}
    if not p.is_dir():raise ValueError("unexpected object")
    for n,x in enumerate(p.iterdir()):
        if n>=256:raise ValueError("object budget")
        mode=x.lstat().st_mode
        counts["REGULAR" if stat.S_ISREG(mode) else "DIRECTORY" if stat.S_ISDIR(mode) else "OTHER"]+=1
    return {"presentAfter":True,"objectKinds":dict(counts)}
def validate_liveness(w):
    samples=w.get("samples",[])
    return bool(len(samples)==2 and w.get("stableProviderIncarnations",0)>0
                and all(x.get("exactProviderProcesses",0)>0 and x.get("foreignQemuArgv")==0
                        and x.get("unreadableProcEntries")==0 for x in samples)
                and len(w.get("sampleMilliseconds",[]))==2
                and w["sampleMilliseconds"][0]>=6500
                and w["sampleMilliseconds"][1]>=7500
                and w["sampleMilliseconds"][1]>w["sampleMilliseconds"][0])
def observe_liveness(proc,root,qemu,guest,sink):
    # Reuse the existing passive /proc witness; no new observer framework.
    # Treat a surviving tracer as distinct from a stable guest incarnation.
    started=time.monotonic();samples=[];times=[];active=False
    try:
        for until in (6.5,7.5,8.0):
            while proc.poll() is None and time.monotonic()-started<until:
                sink.drain();time.sleep(.025)
            sink.drain()
            if proc.poll() is not None:break
            if until<8:
                samples.append(snapshot(root,qemu,guest,set()))
                times.append(round((time.monotonic()-started)*1000))
        active=proc.poll() is None
        w=repeat_facts(samples);w["sampleMilliseconds"]=times
        w["stableTargetLivenessAdmitted"]=validate_liveness(w) and active
        return active,{"kernelLivenessWitness":w,"observationWindowSeconds":8}
    finally:
        retirement=retire(proc)
        # Update the returned mutable dict only if the observation completed.
        if "w" in locals():
            w["allNamespaceChildrenRetired"]=retirement["allNamespaceChildrenRetired"]
            w["launcherReaped"]=retirement["launcherReaped"]
def evaluate(rows,require_liveness=False):
    if len(rows)!=4 or {x["block"] for x in rows}!={1,2}:raise ValueError("cardinality")
    cells=[]
    for b in (1,2):
        group=[x for x in rows if x["block"]==b]
        if len(group)!=2 or {x["shmPresent"] for x in group}!={True,False}:raise ValueError("balance")
        for r in group:
            o=r["observation"];c=o.get("consumer",{});t=o.get("shmTreatment",{});w=o.get("shmWitness",{});d=o.get("capture",{})
            present=r["shmPresent"]
            if (r.get("namespaceExitCode")!=0 or o.get("status")!="OBSERVED_SHM_DOE" or t.get("present") is not present
                or t.get("sameUidProbe")!=("MAPPED_WRITE_READBACK" if present else "ENOENT")
                or t.get("initiallyEmpty") is not True or t.get("noFabricatedState") is not True
                or o.get("sameUidConnectProbe")!="SUCCESS" or o.get("socketRetired") is not True or o.get("namespaceRetired") is not True
                or c.get("launcherReaped") is not True or c.get("traceAtByteLimit") is not False
                or w.get("targetExecObserved") is not True or d.get("receiveBudgetReached") is not False
                or d.get("payloadPersisted") is not False or d.get("replySent") is not False):
                raise ValueError("incomplete treatment")
            if require_liveness:
                k=c.get("kernelLivenessWitness",{})
                if c.get("observationWindowSeconds")!=8 or k.get("allNamespaceChildrenRetired") is not True:
                    raise ValueError("liveness retirement missing")
                if c.get("runningAtObservation") and (k.get("stableTargetLivenessAdmitted") is not True or not validate_liveness(k)):
                    raise ValueError("active tracer without stable target")
            cells.append({"block":b,"shmPresent":present,"exitCode":c["exitCode"],
                          "kernelLivenessWitness":c.get("kernelLivenessWitness",{}),
                          "runningAtObservation":c["runningAtObservation"],"receivedDatagrams":d["receivedDatagrams"],
                          "shmWitness":w,"shmInventory":o["shmInventory"],"guestStartup":o["guestStartup"],
                          "loggingWitness":o["loggingWitness"]})
    outcomes={x:{(c["exitCode"],c["runningAtObservation"]) for c in cells if c["shmPresent"]==x} for x in (False,True)}
    return {"cells":cells,"sameCoarseOutcomes":outcomes[False]==outcomes[True],
            "claim":"SHARED_MEMORY_SUBSTRATE_CONTROLLED_SCREEN","nativeMeshVerified":False,"serviceReadyVerified":False}
class Controls(unittest.TestCase):
    def test_schedule(self):
        for t in ("7590","3000"):
            a=schedule(t);self.assertEqual(a,schedule(t))
            self.assertEqual([x["shmPresent"] for x in a[:2]],list(reversed([x["shmPresent"] for x in a[2:]])))
    def test_path_family(self):
        self.assertTrue(under("/dev/shm/example"))
        for x in ("/dev/shm-other","/dev/shm/../other","/dev/shm/./other"):self.assertFalse(under(x))
    def test_observation(self):
        host='11 execve("/.cre-qemu-static", ["x"], []) = 0\n11 openat(AT_FDCWD, "/dev/shm/private-example", O_RDWR) = -1 ENOENT (No such file)\n'
        guest='11 open("/dev/shm/private-example", O_RDWR) = -1 errno=2 (missing)\n'
        r=facts(guest,host,"/.cre-qemu-static")
        self.assertEqual(r["hostOperations"],[{"operation":"openat","result":"ENOENT","count":1}])
        self.assertEqual(r["guestOperations"],[{"operation":"open","result":"ENOENT","count":1}])
        self.assertNotIn("private-example",json.dumps(r))
    def test_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);(root/"dev").mkdir();self.assertFalse(inventory(root)["presentAfter"])
            (root/"dev/shm").mkdir();(root/"dev/shm/synthetic").write_bytes(b"fixture")
            self.assertEqual(inventory(root)["objectKinds"],{"REGULAR":1})
            self.assertNotIn("synthetic",json.dumps(inventory(root)))
    def test_liveness_gate(self):
        import copy
        w={"samples":[{"exactProviderProcesses":1,"foreignQemuArgv":0,"unreadableProcEntries":0} for _ in range(2)],
           "stableProviderIncarnations":1,"sampleMilliseconds":[6500,7500]}
        self.assertTrue(validate_liveness(w))
        for key,val in (("stableProviderIncarnations",0),("sampleMilliseconds",[100,200]),("samples",[])):
            q=copy.deepcopy(w);q[key]=val;self.assertFalse(validate_liveness(q))
        q=copy.deepcopy(w);q["samples"][1]["foreignQemuArgv"]=1;self.assertFalse(validate_liveness(q))
    def test_refuse_incomplete(self):
        with self.assertRaises(ValueError):evaluate([])
        rows=[{**x,"namespaceExitCode":0,"observation":{"status":"OBSERVED_SHM_DOE"}} for x in schedule("7590")]
        with self.assertRaises(ValueError):evaluate(rows)
if __name__=="__main__":unittest.main()
