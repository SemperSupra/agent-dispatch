#!/usr/bin/env python3
"""Conventional diagnostic logging availability DOE.

One fixed standard UNIX datagram path in an isolated disposable guest /dev
tmpfs. Receive and discard only; no replies, parsing, persistence, real logger
emulation, Mesh endpoint, trust material, or host logging connection.
"""
import collections,errno,json,os,pathlib,random,socket,stat,time,unittest,tempfile
from ipc_witness import host_connects,guest_connects
from provider_diagnostics import summarize_guest,GUEST,PATH_OPS,path_class
from native_probe import drop_and_chroot

P=pathlib.Path
LOG_PATH="/dev/log"
MAX_RECORDS=4096
MAX_BYTES=2*1024*1024
MAX_MSG=8192

def schedule(target):
    a=[False,True];random.Random(105+int(target)).shuffle(a)
    return [{"block":b,"runtime":"PRESENT_RW","tmpPresent":True,"providerPresent":False,"loggingPresent":x}
            for b,order in ((1,a),(2,list(reversed(a)))) for x in order]

class Sink:
    def __init__(self,path):
        self.path=path;self.sock=None;self.identity=None
        self.records=0;self.total=0;self.truncated=0;self.cap=False
        if path.exists() or path.is_symlink():raise ValueError("socket collision")
        try:
            self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
            self.sock.bind(str(path));st=path.lstat()
            if not stat.S_ISSOCK(st.st_mode):raise ValueError("not a socket")
            self.identity=(st.st_dev,st.st_ino)
            path.chmod(0o666);self.sock.setblocking(False)
        except Exception:
            self.close()
            raise
    def drain(self):
        for _ in range(256):
            if self.records>=MAX_RECORDS or self.total>=MAX_BYTES:
                self.cap=True;break
            try:data,_,flags,_=self.sock.recvmsg(MAX_MSG)
            except BlockingIOError:break
            self.records+=1;self.total+=len(data);self.truncated+=bool(flags&socket.MSG_TRUNC)
            del data
    def report(self):
        return {"receivedDatagrams":self.records,"receivedBytes":self.total,
                "truncatedDatagrams":self.truncated,"receiveBudgetReached":self.cap or self.total>=MAX_BYTES or self.records>=MAX_RECORDS,
                "replySent":False,"payloadPersisted":False,"stockLoggerExecuted":False}
    def close(self):
        if self.sock is not None:self.sock.close();self.sock=None
        if self.identity is not None:
            st=self.path.lstat()
            if not stat.S_ISSOCK(st.st_mode) or (st.st_dev,st.st_ino)!=self.identity:
                raise ValueError("socket ownership changed")
            self.path.unlink();self.identity=None

def verify_mount(root):
    p=root/"dev"
    if os.getpid()!=1 or p.is_symlink() or not p.is_dir() or not os.path.ismount(p) or p.stat().st_dev==root.stat().st_dev:
        raise ValueError("isolated device mount required")
    # Require the specific guest mount to be a tmpfs, not a bind of host /dev.
    entries=[l.split() for l in P("/proc/self/mountinfo").read_text().splitlines()]
    rows=[r for r in entries if r[4]==str(p) and "-" in r]
    if len(rows)!=1 or rows[0][rows[0].index("-")+1]!="tmpfs":raise ValueError("device mount type")
    path=p/"log"
    if path.exists() or path.is_symlink():raise ValueError("unexpected stock or existing socket")
    return path

def probe(root,uid,gid,last_cap,sink):
    # Independently connect using the same chroot and nonroot/capability boundary.
    # No message is sent. The child closes its inherited receiver descriptor.
    pid=os.fork()
    if pid==0:
        code=99
        try:
            if sink is not None:sink.sock.close()
            drop_and_chroot(root,uid,gid,last_cap)
            with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as s:
                try:s.connect(LOG_PATH);code=0
                except OSError as e:code=2 if e.errno==errno.ENOENT else 98
        except BaseException:code=99
        os._exit(code)
    _,status=os.waitpid(pid,0)
    return {0:"SUCCESS",2:"ENOENT"}.get(os.waitstatus_to_exitcode(status),"REFUSED")

def wait(proc,seconds,sink=None):
    deadline=time.monotonic()+seconds
    while proc.poll() is None:
        if sink is not None:sink.drain()
        if time.monotonic()>=deadline:
            import subprocess
            raise subprocess.TimeoutExpired("bounded target",seconds)
        time.sleep(0.01)
    if sink is not None:sink.drain()

def connection_facts(guest,host,exe):
    gs=guest_connects(guest);_,hs,scope=host_connects(host,exe)
    def coarse(s):return s if s in ("SUCCESS","ENOENT") else "OTHER"
    concordant=bool(gs and hs and len({x[0] for x in gs})==1 and scope["targetExecObserved"]
        and not scope["foreignSocketOrConnectLines"] and not scope["unfinishedOrResumedLines"]
        and [(fd,state) for _,fd,state in gs]==[(fd,coarse(state)) for fd,state,_,_,_ in hs])
    log=[x for x in hs if x[4]==LOG_PATH and x[2:4]==("UNIX","UNIX")]
    return {"orderedWitnessMatched":concordant,"guestConnects":len(gs),"hostConnects":len(hs),
        "loggingConnectResults":dict(collections.Counter(x[1] for x in log)),
        "otherConnectResults":dict(collections.Counter(x[1] for x in hs if x not in log)),
        "loggingPathAdmitted":bool(concordant and log),"meshSpecificResourceVerified":False}

def guest_startup(raw):
    # Fixed categories only; guest syscall trace is not a full call graph.
    summary=summarize_guest(raw)
    errors=collections.Counter();paths=collections.Counter();n=0
    import re
    quoted=re.compile(r'^"(/[^"\\]{1,2048})"(?=[,\s)])')
    for line in raw.splitlines():
        m=GUEST.match(line)
        if not m:continue
        name,args,ret,err=m.groups()
        if name not in PATH_OPS and name!="ioctl":continue
        n+=1
        if int(ret)<0:
            status=err if err in {"1","2","5","6","13","19","20","22","25","30","38","95"} else "OTHER"
            errors[status]+=1
            if name in PATH_OPS:
                q=quoted.match(args)
                paths[path_class(q[1] if q else None)]+=1
    summary.update(parsedDiagnostics=n,failedErrnoNumbers=dict(errors),failedPathFamilies=dict(paths),
                   claim="BOUNDED_GUEST_STARTUP_DIAGNOSTICS",causalDependencyVerified=False)
    return summary

def evaluate(rows):
    if len(rows)!=4 or {x["block"] for x in rows}!={1,2}:raise ValueError("design cardinality")
    cells=[]
    for b in (1,2):
        group=[x for x in rows if x["block"]==b]
        if len(group)!=2 or {x["loggingPresent"] for x in group}!={True,False}:raise ValueError("design balance")
        for r in group:
            o=r["observation"];c=o.get("consumer",{});w=o.get("loggingWitness",{});d=o.get("capture",{})
            present=r["loggingPresent"]
            if (r.get("namespaceExitCode")!=0 or o.get("status")!="OBSERVED_LOGGING_DOE"
                or o.get("sameUidConnectProbe")!=("SUCCESS" if present else "ENOENT")
                or o.get("socketRetired") is not True or o.get("namespaceRetired") is not True
                or c.get("launcherReaped") is not True or c.get("traceAtByteLimit") is not False
                or w.get("orderedWitnessMatched") is not True or w.get("loggingPathAdmitted") is not True
                or not w.get("loggingConnectResults") or d.get("receiveBudgetReached") is not False
                or d.get("truncatedDatagrams")!=0 or d.get("replySent") is not False or d.get("payloadPersisted") is not False
                or (present and (w["loggingConnectResults"]!={"SUCCESS":sum(w["loggingConnectResults"].values())} or d["receivedDatagrams"]<=0))
                or (not present and (w["loggingConnectResults"]!={"ENOENT":sum(w["loggingConnectResults"].values())} or d["receivedDatagrams"]!=0))):
                raise ValueError("incomplete treatment or witness")
            cells.append({"block":b,"loggingPresent":present,"exitCode":c["exitCode"],
                          "runningAtObservation":c["runningAtObservation"],"loggingConnectResults":w["loggingConnectResults"],
                          "otherConnectResults":w["otherConnectResults"],"receivedDatagrams":d["receivedDatagrams"],
                          "guestStartup":o["guestStartup"]})
    outcomes={x:{(c["exitCode"],c["runningAtObservation"]) for c in cells if c["loggingPresent"]==x} for x in (False,True)}
    return {"cells":cells,"sameCoarseOutcomes":outcomes[False]==outcomes[True],
            "claim":"LOGGING_AVAILABILITY_CONTROLLED_STARTUP_SCREEN","serviceReadyVerified":False,
            "stockLoggerVerified":False,"nativeMeshVerified":False}

class Controls(unittest.TestCase):
    def test_receive_and_retirement(self):
        with tempfile.TemporaryDirectory() as d:
            path=P(d)/"fixture";s=Sink(path)
            try:
                with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as c:
                    c.connect(str(path));c.send(b"fixture")
                s.drain();r=s.report()
                self.assertEqual(r["receivedDatagrams"],1);self.assertEqual(r["receivedBytes"],7)
                self.assertNotIn("fixture",json.dumps(r));self.assertFalse(r["replySent"])
            finally:s.close()
            self.assertFalse(path.exists())
    def test_refuse_collision(self):
        with tempfile.TemporaryDirectory() as d:
            p=P(d)/"fixture";p.write_text("unchanged")
            with self.assertRaises(ValueError):Sink(p)
            self.assertEqual(p.read_text(),"unchanged")
    def test_schedule(self):
        for t in ("7590","3000"):
            a=schedule(t);self.assertEqual(a,schedule(t))
            self.assertEqual([x["loggingPresent"] for x in a[:2]],list(reversed([x["loggingPresent"] for x in a[2:]])))
    def test_connect_witness(self):
        h='11 execve("/.cre-qemu-static", ["x"], []) = 0\n11 socket(AF_UNIX, SOCK_DGRAM, 0) = 3\n11 connect(3, {sa_family=AF_UNIX, sun_path="/dev/log"}, 110) = 0\n'
        r=connection_facts("11 connect(3,0x1,110) = 0\n",h,"/.cre-qemu-static")
        self.assertTrue(r["loggingPathAdmitted"]);self.assertEqual(r["loggingConnectResults"],{"SUCCESS":1})
        self.assertFalse(connection_facts("",h,"/.cre-qemu-static")["loggingPathAdmitted"])
    def test_guest_summary(self):
        r=guest_startup('11 open("/etc/private-fixture",O_RDONLY) = -1 errno=2 (missing)\n11 ioctl(3,0,0) = 0\n')
        self.assertEqual(r["failedErrnoNumbers"],{"2":1});self.assertEqual(r["failedPathFamilies"],{"ETC":1})
        self.assertNotIn("private-fixture",json.dumps(r))
    def test_evaluation_negative(self):
        import copy
        rows=[]
        for c in schedule("7590"):
            p=c["loggingPresent"]
            rows.append({**c,"namespaceExitCode":0,"observation":{"status":"OBSERVED_LOGGING_DOE","sameUidConnectProbe":"SUCCESS" if p else "ENOENT",
                "socketRetired":True,"namespaceRetired":True,"consumer":{"exitCode":1,"runningAtObservation":False,"launcherReaped":True,"traceAtByteLimit":False},
                "loggingWitness":{"orderedWitnessMatched":True,"loggingPathAdmitted":True,"loggingConnectResults":{"SUCCESS" if p else "ENOENT":1},"otherConnectResults":{}},
                "capture":{"receiveBudgetReached":False,"truncatedDatagrams":0,"receivedDatagrams":int(p),"replySent":False,"payloadPersisted":False},"guestStartup":{}}})
        self.assertTrue(evaluate(rows)["sameCoarseOutcomes"])
        for field in ("socketRetired","namespaceRetired"):
            bad=copy.deepcopy(rows);bad[0]["observation"][field]=False
            with self.assertRaises(ValueError):evaluate(bad)
        bad=copy.deepcopy(rows);bad[0]["observation"]["loggingWitness"]["orderedWitnessMatched"]=False
        with self.assertRaises(ValueError):evaluate(bad)
        bad=copy.deepcopy(rows);next(x for x in bad if x["loggingPresent"])["observation"]["capture"]["receivedDatagrams"]=0
        with self.assertRaises(ValueError):evaluate(bad)

if __name__=="__main__":unittest.main()
