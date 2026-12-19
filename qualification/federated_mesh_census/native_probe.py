#!/usr/bin/env python3
"""Bounded original-service startup observation in QEMU user mode.

Public pinned input only. Read-only disposable chroot; isolated PID/net/mount/
IPC/UTS namespaces, no root or capabilities in target. No credentials, enrollment,
network access outside loopback, service mutations or raw trace publication.
A guest syscall or library open is not proof of main(), service readiness or Mesh.
"""
import collections,ctypes,json,os,pathlib,random,re,resource,shutil,signal,stat,subprocess,sys,tempfile,time,unittest
from census import TARGETS,extract,digest
from ipc_witness import compare as compare_ipc
from abi import PINS,metadata
from loader import UNIT_PINS,index_root,contained_regular,elf_identity,machine_matches,interpreter,unit_facts,guest_name

P=pathlib.Path
QEMU_PATH="/.cre-qemu-static"
MAX_TRACE=2*1024*1024
OBSERVE_SECONDS=5
CALLS={"open","openat","close","mmap","mmap2","munmap","mprotect","socket","socketpair","connect","bind","listen","accept","accept4","sendto","recvfrom","sendmsg","recvmsg","poll","select","epoll_wait","ioctl","read","write","exit","exit_group","futex"}
LINE=re.compile(r'^\s*\d+\s+([a-zA-Z0-9_]+)\((.*)\)\s+=\s+(-?\d+)(?:\s|$)')
OPEN_PATH=re.compile(r'^(?:[^,]+,\s*)?"(/[^"\\]{1,2048})"\s*,')

FAMILY=re.compile(r"\b(?:AF|PF)_(UNIX|LOCAL|INET6|INET|NETLINK|PACKET|UNSPEC)\b")
ERRNO=re.compile(r"\berrno=(\d{1,4})\b")
def family(args):
    # Socket creation first argument or explicit sockaddr family only.
    m=FAMILY.fullmatch(args.split(",",1)[0].strip())
    if not m:
        m=re.search(r"\bsa_family\s*=\s*((?:AF|PF)_(?:UNIX|LOCAL|INET6|INET|NETLINK|PACKET|UNSPEC))\b",args)
        if m:m=FAMILY.fullmatch(m[1])
    if not m:return "UNKNOWN"
    return "UNIX" if m[1]=="LOCAL" else m[1]

def trace_facts(raw,root,idx):
    calls=collections.Counter();errors=collections.Counter();opens=set();lines=0
    socket_families=collections.Counter();connect_families=collections.Counter();connect_errno=collections.Counter()
    for line in raw.splitlines():
        m=LINE.match(line)
        if not m:continue
        name,args,value=m.groups();lines+=1
        if name in CALLS:
            calls[name]+=1
            if int(value)<0:errors[name]+=1
        if name=="socket":socket_families[family(args)]+=1
        if name=="connect":
            connect_families[family(args)]+=1
            if int(value)<0:
                e=ERRNO.search(line[m.end(3):])
                connect_errno[e[1] if e else "UNKNOWN"]+=1
        if name in ("open","openat") and int(value)>=0:
            p=OPEN_PATH.match(args)
            if p is None:continue
            base=P(p[1]).name
            possible=[k for k in PINS if base==k or (".so" in k and base.startswith(k.split(".so",1)[0]+".so"))]
            if not possible:continue
            try:
                f,_=contained_regular(root,p[1])
                h=digest(f)
                opens.update(k for k in possible if h==PINS[k][idx])
            except (OSError,ValueError):pass
    low=raw.lower()
    error=("MISSING_SHARED_OBJECT" if "error while loading shared libraries" in low or "can't load library" in low else
           "RELOCATION_OR_SYMBOL" if "relocation error" in low or "undefined symbol" in low or "can't resolve symbol" in low else
           "INTERPRETER_UNAVAILABLE" if "could not open" in low and "qemu" in low else
           "ILLEGAL_INSTRUCTION" if "illegal instruction" in low else
           "TARGET_SIGNAL" if "uncaught target signal" in low else "NONE_CLASSIFIED")
    return {"guestSyscallLines":lines,"selectedCalls":dict(calls),"negativeReturnCounts":dict(errors),
            "exactComponentSuccessfulOpens":sorted(opens),"stderrClass":error,
            "socketFamilyCounts":dict(socket_families),"connectExplicitFamilyCounts":dict(connect_families),
            "connectNegativeErrnoCounts":dict(connect_errno)}

def command(argv,timeout=15):
    result=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,check=True)
    return result.stdout

def regular_dir(p):
    if not stat.S_ISDIR(p.lstat().st_mode):raise ValueError("mount target not directory")

def verify_scope():
    links=json.loads(command(["ip","-j","link","show"]))
    if [x["ifname"] for x in links]!=["lo"]:raise ValueError("network scope")
    for args in (["ip","-j","route","show","default"],["ip","-6","-j","route","show","default"]):
        if json.loads(command(args)):raise ValueError("default route")
    command(["ip","link","set","lo","up"])
    return {"onlyLoopback":True,"ipv4DefaultRoute":False,"ipv6DefaultRoute":False}

def prepare_mounts(root):
    # No host data bind mounts besides the newly extracted root itself.
    regular_dir(root)
    for name in ("proc","dev"):
        p=root/name
        if not p.exists() and not p.is_symlink():p.mkdir(mode=0o755)
        regular_dir(p)
    command(["mount","--bind",str(root),str(root)])
    command(["mount","-o","remount,bind,ro,nosuid,nodev",str(root)])
    command(["mount","-t","proc","-o","ro,nosuid,nodev,noexec","proc",str(root/"proc")])
    command(["mount","-t","tmpfs","-o","rw,nosuid,noexec,mode=0755,size=1m","tmpfs",str(root/"dev")])
    for name,minor in (("null",3),("zero",5),("random",8),("urandom",9)):
        os.mknod(root/"dev"/name,stat.S_IFCHR|0o666,os.makedev(1,minor))
        (root/"dev"/name).chmod(0o666)
    return {"stockRootReadOnly":True,"namespaceProcReadOnly":True,"minimalPseudoDevices":4}

def drop_and_chroot(root,uid,gid,last_cap):
    if uid==0 or gid==0:raise ValueError("root target forbidden")
    libc=ctypes.CDLL(None,use_errno=True)
    def prctl(n,a):
        if libc.prctl(n,ctypes.c_ulong(a),0,0,0)!=0:raise OSError(ctypes.get_errno(),"prctl")
    os.chroot(root);os.chdir("/")
    os.setgroups([])
    for cap in range(last_cap+1):prctl(24,cap) # PR_CAPBSET_DROP
    prctl(38,1) # PR_SET_NO_NEW_PRIVS
    os.setgid(gid);os.setuid(uid)
    if os.getuid()!=uid or os.geteuid()!=uid or os.getgid()!=gid:raise ValueError("identity")
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_TRACE,MAX_TRACE))
    resource.setrlimit(resource.RLIMIT_CPU,(8,8))
    resource.setrlimit(resource.RLIMIT_NOFILE,(128,128))

def observe_process(root,uid,gid,cpu,argv,idx,scratch,label,last_cap,traced=True):
    out=scratch/(label+".out");err=scratch/(label+".err")
    running=False;retired=False;pid=None
    started=time.monotonic()
    host_trace=scratch/(label+".host")
    host_enabled=traced and label=="meshd"
    env={"PATH":"/bin:/usr/bin","HOME":"/","LANG":"C","LC_ALL":"C","QEMU_LD_PREFIX":"/"}
    guest_cmd=[QEMU_PATH,"-cpu",cpu,*(["-strace"] if traced else []),*argv]
    if host_enabled:
        # Observer remains outside chroot, target drops privileges before QEMU exec.
        command_line=["strace","-f","-qq","-s","256","-e","trace=execve,socket,connect,close,dup,dup2,dup3,fcntl",
                      "-o",str(host_trace),"--",sys.executable,str(P(__file__).resolve()),"child",
                      str(root),str(uid),str(gid),str(last_cap),*guest_cmd]
        def prepare_observer():
            resource.setrlimit(resource.RLIMIT_FSIZE,(MAX_TRACE,MAX_TRACE))
            resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        preexec=prepare_observer
    else:
        command_line=guest_cmd
        preexec=lambda:drop_and_chroot(root,uid,gid,last_cap)
    with out.open("wb") as o,err.open("wb") as e:
        proc=subprocess.Popen(command_line,stdout=o,stderr=e,env=env,
            stdin=subprocess.DEVNULL,close_fds=True,start_new_session=True,
            preexec_fn=preexec)
        pid=proc.pid
        try:
            proc.wait(timeout=OBSERVE_SECONDS)
        except subprocess.TimeoutExpired:
            running=True
            try:os.killpg(pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:os.killpg(pid,signal.SIGKILL)
                except ProcessLookupError:pass
                proc.wait(timeout=2)
        retired=proc.poll() is not None
    raw=err.read_bytes()[:MAX_TRACE].decode("utf-8","replace") if traced else ""
    facts=trace_facts(raw,root,idx) if traced else {}
    if host_enabled:
        if host_trace.is_file():
            host_raw=host_trace.read_bytes()[:MAX_TRACE].decode("utf-8","replace")
            mesh,_=contained_regular(root,argv[0])
            facts["ipcWitness"]=compare_ipc(raw,host_raw,QEMU_PATH,root,mesh)
            facts["hostTraceAtByteLimit"]=host_trace.stat().st_size>=MAX_TRACE
            host_trace.unlink()
        else:facts["ipcWitness"]={"claim":"UNKNOWN","targetExecObserved":False}
    facts.update(traced=traced,elapsedMilliseconds=round((time.monotonic()-started)*1000),
                 exitCode=proc.returncode,runningAtObservation=running,launcherReaped=retired,
                 guestIdentityNonroot=True,noNewPrivileges=True,capabilityBoundingSetEmpty=True,
                 stdoutBytes=out.stat().st_size,stderrBytes=err.stat().st_size,
                 traceAtByteLimit=err.stat().st_size>=MAX_TRACE)
    out.unlink();err.unlink()
    return facts

def helper(root,target,uid,gid,result,traced):
    idx=0 if target=="7590" else 1
    report={"scope":"BOUNDED_QEMU_USER_STARTUP_ONLY","nativeMesh":False,
            "serviceReadyVerified":False,"creLiveAdapterVerified":False,"status":"NOT_QUALIFIED"}
    try:
        if os.geteuid()!=0 or uid==0 or gid==0:raise ValueError("namespace setup identity")
        report.update(verify_scope())
        last_cap=int(P("/proc/sys/kernel/cap_last_cap").read_text())
        if not 0<=last_cap<=63:raise ValueError("capability budget")
        names,_=index_root(root)
        mesh=names["meshd"][0]
        if len(names["meshd"])!=1 or digest(mesh)!=PINS["meshd"][idx]:raise ValueError("meshd pin")
        busy,_=contained_regular(root,"/bin/busybox")
        if not machine_matches(elf_identity(mesh),elf_identity(busy)):raise ValueError("control ABI")
        cpu="24KEc" if target=="7590" else "max"
        report["cpuProfile"]=cpu
        report.update(prepare_mounts(root))
        with tempfile.TemporaryDirectory(prefix="native-trace-") as d:
            scratch=P(d)
            ctl=observe_process(root,uid,gid,cpu,["/bin/busybox","true"],idx,scratch,"control",last_cap,traced)
            report["shippedControl"]=ctl
            if ctl["exitCode"]!=0 or not ctl["launcherReaped"] or (traced and not ctl["guestSyscallLines"]):
                report["status"]="SHIPPED_CONTROL_REFUSED"
            else:
                trial=observe_process(root,uid,gid,cpu,[guest_name(root,mesh)],idx,scratch,"meshd",last_cap,traced)
                report["meshdAttempt"]=trial
                report["status"]="OBSERVED_QEMU_STARTUP" if trial["launcherReaped"] and (not traced or trial["guestSyscallLines"]>0) else "PARTIAL_STARTUP_OBSERVATION"
    except Exception as e:
        report["errorClass"]=type(e).__name__
    result.write_text(json.dumps(report,sort_keys=True)+"\n")
    return 0

SEED=84
def schedule(target):
    rng=random.Random(SEED+int(target))
    # Randomize first pair, then reverse the order in the second block.
    # This avoids accidental complete aliasing of treatment and run order.
    levels=[False,True];rng.shuffle(levels)
    return [{"block":block,"traced":level}
            for block,order in ((1,levels),(2,list(reversed(levels)))) for level in order]

def compare_trials(rows):
    if len(rows)!=4 or {r["block"] for r in rows}!={1,2}:raise ValueError("DOE cardinality")
    pairs=[]
    for block in (1,2):
        cells=[r for r in rows if r["block"]==block]
        if len(cells)!=2 or {r["traced"] for r in cells}!={False,True}:raise ValueError("DOE imbalance")
        if any(r["observation"]["status"]!="OBSERVED_QEMU_STARTUP" for r in cells):raise ValueError("DOE incomplete")
        a,b=(next(r["observation"]["meshdAttempt"] for r in cells if r["traced"]==x) for x in (False,True))
        pairs.append({"block":block,"sameExitCode":a["exitCode"]==b["exitCode"],
                      "sameRunningAtObservation":a["runningAtObservation"]==b["runningAtObservation"],
                      "traceMinusUntracedMilliseconds":b["elapsedMilliseconds"]-a["elapsedMilliseconds"]})
    return {"pairs":pairs,"sameCoarseOutcomes":all(p["sameExitCode"] and p["sameRunningAtObservation"] for p in pairs),
            "claim":"COARSE_OUTCOME_COMPARISON_ONLY"}

def main(target,out,donor):
    version,url,size,pin,source=TARGETS[target]
    idx=0 if target=="7590" else 1
    report={"schema":"public.mesh-qemu-observer-doe/v1","target":target,"version":version,"sourceClass":source,
            "status":"NOT_QUALIFIED","nativeMesh":False,"creLiveAdapterVerified":False,"privateCustody":False,
            "signatureVerified":False,"physicalDeviceAccess":False,"serviceReadyVerified":False}
    try:
        if os.geteuid()==0 or os.getegid()==0:raise ValueError("unprivileged acquisition required")
        sys.path.insert(0,str(donor/"scripts"))
        from fritz_qemu_user_probe import acquire_exact
        with tempfile.TemporaryDirectory(prefix="mesh-native-") as d:
            tmp=P(d);image=tmp/"image"
            report["imageIdentity"]=acquire_exact(image,url=url,expected_size=size,expected_sha256=pin)
            choices=[]
            for root in extract(image,tmp):
                names,_=index_root(root)
                if all(len(names[k])==1 for k in [*PINS,*UNIT_PINS]):choices.append((root,names))
            if len(choices)!=1:raise ValueError("cohort root")
            root,names=choices[0];cohort={k:names[k][0] for k in PINS}
            if any(digest(p)!=PINS[k][idx] for k,p in cohort.items()):raise ValueError("component pin")
            if any(digest(names[k][0])!=v for k,v in UNIT_PINS.items()):raise ValueError("unit pin")
            report.update(componentPinsMatched=len(cohort),unitPinsMatched=len(UNIT_PINS))
            unit=unit_facts(root,names["meshd.service"][0],cohort["meshd"])
            if unit["entrypoint"]!="EXACT_PINNED_MESHD" or unit["argumentCount"]!=0 or unit["type"]!="notify":raise ValueError("unit entrypoint")
            header=elf_identity(cohort["meshd"])
            if not header or header["class"]!=32 or (header["machine"],header["endian"])!=((8,"big") if idx==0 else (40,"little")):raise ValueError("target ABI")
            qemu=shutil.which("qemu-mips-static" if idx==0 else "qemu-arm-static")
            if not qemu or interpreter(metadata(P(qemu),"-l")) is not None:raise ValueError("static emulator required")
            q=root/QEMU_PATH.lstrip("/")
            if q.exists() or q.is_symlink():raise ValueError("overlay collision")
            shutil.copyfile(qemu,q);q.chmod(0o555)
            report["design"]={"factor":"QEMU_STRACE","seed":SEED+int(target),"freshNamespacePerTrial":True,"replicatesPerLevel":2,"order":"RANDOM_FIRST_PAIR_COUNTERBALANCED_SECOND"}
            report["trials"]=[]
            for n,cell in enumerate(schedule(target)):
                result=tmp/("namespace-"+str(n)+".json")
                cp=subprocess.run(["sudo","-n","unshare","--net","--pid","--fork","--kill-child",
                   "--mount","--propagation","private","--mount-proc","--ipc","--uts",sys.executable,
                   str(P(__file__).resolve()),"namespace",str(root),target,str(os.getuid()),str(os.getgid()),str(result),"1" if cell["traced"] else "0"],
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=45)
                row={**cell,"namespaceExitCode":cp.returncode}
                if cp.returncode or not result.is_file():
                    row["observation"]={"status":"NAMESPACE_REFUSED"}
                else:row["observation"]=json.loads(result.read_text())
                report["trials"].append(row)
                if cp.returncode or not result.is_file():break
            report["comparison"]=compare_trials(report["trials"])
            report["stockImageUnchanged"]=digest(image)==pin
            report["selectedComponentsUnchanged"]=all(digest(p)==PINS[k][idx] for k,p in cohort.items())
            if not report["stockImageUnchanged"] or not report["selectedComponentsUnchanged"]:raise ValueError("stock drift")
            report["status"]="OBSERVED_QEMU_DOE"
    except Exception as e:report["errorClass"]=type(e).__name__
    out.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("QEMU_MESH_RECEIPT",json.dumps(report,sort_keys=True),flush=True)
    return 0 if report["status"]=="OBSERVED_QEMU_DOE" else 2

class Controls(unittest.TestCase):
    def test_trace_counts_and_nonpublication(self):
        with tempfile.TemporaryDirectory() as d:
            r=trace_facts('123 open("/secret/synthetic",0) = 3\n123 socket(1,2,0) = -1 errno=13\n123 exit_group(0) = 0\n',P(d),0)
            self.assertEqual(r["guestSyscallLines"],3)
            self.assertEqual(r["negativeReturnCounts"],{"socket":1})
            self.assertNotIn("secret",json.dumps(r))
    def test_loader_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(trace_facts("error while loading shared libraries",P(d),0)["stderrClass"],"MISSING_SHARED_OBJECT")
    def test_missing_trace(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(trace_facts("arbitrary diagnostic",P(d),0)["guestSyscallLines"],0)
    def test_mount_symlink_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);(root/"link").symlink_to("/")
            with self.assertRaises(ValueError):regular_dir(root/"link")
    def test_root_target_refused(self):
        with self.assertRaises(ValueError):drop_and_chroot(P("/"),0,0,0)
    def test_errno_and_family_closed_counts(self):
        with tempfile.TemporaryDirectory() as d:
            raw='123 socket(PF_LOCAL,SOCK_STREAM,0) = 3\n123 connect(3,{sa_family=AF_UNIX,secret="/synthetic"},110) = -1 errno=2 (missing)\n123 connect(3,0x1234,110) = -1 errno=146 (refused)\n123 connect(3,0x1234,110) = -1\n'
            r=trace_facts(raw,P(d),0)
            self.assertEqual(r["socketFamilyCounts"],{"UNIX":1})
            self.assertEqual(r["connectExplicitFamilyCounts"],{"UNIX":1,"UNKNOWN":2})
            self.assertEqual(r["connectNegativeErrnoCounts"],{"2":1,"146":1,"UNKNOWN":1})
            self.assertNotIn("synthetic",json.dumps(r))
    def test_block_schedule(self):
        for target in ("7590","3000"):
            a=schedule(target);self.assertEqual(a,schedule(target));self.assertEqual(len(a),4)
            for block in (1,2):self.assertEqual({r["traced"] for r in a if r["block"]==block},{True,False})
            self.assertEqual([r["traced"] for r in a[:2]],list(reversed([r["traced"] for r in a[2:]])))
    def test_doe_comparison_and_failure(self):
        def row(block,level,code,ms):
            return {"block":block,"traced":level,"observation":{"status":"OBSERVED_QEMU_STARTUP","meshdAttempt":{"exitCode":code,"runningAtObservation":False,"elapsedMilliseconds":ms}}}
        rows=[row(1,False,1,1),row(1,True,1,3),row(2,False,1,5),row(2,True,2,6)]
        r=compare_trials(rows);self.assertFalse(r["sameCoarseOutcomes"]);self.assertEqual(r["pairs"][0]["traceMinusUntracedMilliseconds"],2)
        with self.assertRaises(ValueError):compare_trials(rows[:-1])

if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:unittest.main(argv=[sys.argv[0]])
    elif sys.argv[1]=="child":
        root=P(sys.argv[2]);uid,gid,last=map(int,sys.argv[3:6]);argv=sys.argv[6:]
        if not argv or argv[0]!=QEMU_PATH:sys.exit(2)
        drop_and_chroot(root,uid,gid,last)
        os.execve(QEMU_PATH,argv,{"PATH":"/bin:/usr/bin","HOME":"/","LANG":"C","LC_ALL":"C","QEMU_LD_PREFIX":"/"})
    elif sys.argv[1]=="namespace":sys.exit(helper(P(sys.argv[2]),sys.argv[3],int(sys.argv[4]),int(sys.argv[5]),P(sys.argv[6]),sys.argv[7]=="1"))
    else:sys.exit(main(sys.argv[1],P(sys.argv[2]),P(sys.argv[3])))
