#!/usr/bin/env python3
"""D0e: test ordinary volatile runtime directory provisioning.

No stock script execution, credential/environment fabrication, custom device
node, privileged guest, listener substitute or policy change. Only empty
namespace-local tmpfs overlays of an independently verified empty /var.
Three levels distinguish directory presence from writable runtime storage.
"""
import collections,errno,json,os,pathlib,random,re,stat,subprocess,unittest
P=pathlib.Path
LEVELS=("MISSING","PRESENT_RO","PRESENT_RW")
PID_NAME=re.compile(rb"/var/run/[A-Za-z0-9_.-]{1,80}\.pid\x00")
TRACE=re.compile(r'^\s*(\d+)\s+(open|openat|creat|unlink|unlinkat)\((.*)\)\s+=\s+(-?\d+)(?:\s+([A-Z][A-Z0-9_]+))?')
ERRNOS={"ENOENT","EACCES","EROFS","EPERM","ENOTDIR","EEXIST","ENOSPC"}

def pid_candidates(provider):
    # Source-bound ordinary PID-file path(s), never exported as receipt fields.
    if provider.stat().st_size>32*1024*1024:raise ValueError("provider byte budget")
    return {m.group()[:-1].decode("ascii") for m in PID_NAME.finditer(provider.read_bytes())}

def verify_stock_var(root):
    v=root/"var"
    if not stat.S_ISDIR(v.lstat().st_mode) or any(v.iterdir()):raise ValueError("nonempty stock var")
    return v

def command(args):
    subprocess.run(args,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)

def install_runtime(root,level,uid,gid):
    if level not in LEVELS or uid==0 or gid==0:raise ValueError("invalid level or identity")
    v=verify_stock_var(root)
    if not os.statvfs(root).f_flag&os.ST_RDONLY:raise ValueError("stock root not readonly")
    if level!="MISSING":
        command(["mount","-t","tmpfs","-o","nosuid,nodev,noexec,mode=0755,size=4m","tmpfs",str(v)])
        d=v/"run";d.mkdir(mode=0o700);os.chown(d,uid,gid)
        if level=="PRESENT_RO":command(["mount","-o","remount,ro,nosuid,nodev,noexec",str(v)])
    d=v/"run";present=d.is_dir()
    readonly=bool(os.statvfs(v).f_flag&os.ST_RDONLY)
    if present!=(level!="MISSING") or readonly!=(level!="PRESENT_RW"):raise ValueError("runtime treatment mismatch")
    # Independent create/unlink test by same unprivileged user as target.
    # No PID file or trust data created. Probe name unique, removed immediately.
    r,w=os.pipe()
    pid=os.fork()
    if pid==0:
        os.close(r);code=255
        try:
            os.setgroups([]);os.setgid(gid);os.setuid(uid)
            f=d/".cre-runtime-write-probe"
            fd=os.open(f,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            os.close(fd);f.unlink();code=0
        except OSError as e:code=e.errno or 255
        finally:
            os.write(w,str(code).encode("ascii"));os.close(w);os._exit(0)
    os.close(w)
    data=os.read(r,16);os.close(r);_,status=os.waitpid(pid,0)
    if status or not data.isdigit():raise ValueError("runtime witness failed")
    code=int(data)
    valid=(code==errno.ENOENT if level=="MISSING" else code in (errno.EROFS,errno.EACCES) if level=="PRESENT_RO" else code==0)
    if not valid:raise ValueError("runtime write expectation mismatch")
    if present and any(d.iterdir()):raise ValueError("runtime probe residue")
    return {"level":level,"stockVarEmpty":True,"runtimePresent":present,"runtimeReadOnly":readonly,
            "nonrootWriteProbe":errno.errorcode.get(code,"SUCCESS" if code==0 else "UNKNOWN"),
            "probeResidueAbsent":True,"noTrustDataCreated":True}

def pidfile_facts(raw,qemu,pids):
    marker=re.compile(r"^\s*(\d+)\s+execve\("+re.escape(json.dumps(qemu))+r",.*\)\s+=\s+0\s*$")
    producer=None;counts=collections.Counter();foreign=0;gaps=0
    for i,line in enumerate(raw.splitlines()):
        if i>=20000:raise ValueError("trace budget")
        m=marker.match(line)
        if m:
            if producer is not None:raise ValueError("multiple target execs")
            producer=int(m[1]);continue
        if producer is None:continue
        if "<unfinished ...>" in line or "resumed>" in line:
            if re.search(r"\b(?:open|openat|creat|unlink|unlinkat)\b",line):gaps+=1
            continue
        m=TRACE.match(line)
        if not m:continue
        pid,name,args,ret,err=m.groups()
        # First quoted path only, exact candidate; no argument/path retained.
        path=re.search(r'"([^"\\]{1,2048})"',args)
        if not path or path[1] not in pids:continue
        if int(pid)!=producer:foreign+=1;continue
        state="SUCCESS" if int(ret)>=0 else err if err in ERRNOS else "OTHER_FAILURE"
        counts[(name,state,"CREATE" if "O_CREAT" in args or name=="creat" else "OTHER")]+=1
    return {"targetExecObserved":producer is not None,"pidfileLiteralCandidates":len(pids),
            "candidatePathEvents":[{"syscall":k[0],"result":k[1],"operation":k[2],"count":n} for k,n in sorted(counts.items())],
            "foreignCandidateEvents":foreign,"pathTraceGaps":gaps,
            "claim":"EXACT_PIDFILE_PATH_OBSERVATIONS_ONLY"}

def schedule(target):
    a=list(LEVELS);random.Random(90+int(target)).shuffle(a)
    return [{"block":b,"runtime":v} for b,order in ((1,a),(2,list(reversed(a)))) for v in order]

def evaluate(rows):
    if len(rows)!=6 or {x["block"] for x in rows}!={1,2}:raise ValueError("runtime design cardinality")
    cells=[]
    for b in (1,2):
        group=[x for x in rows if x["block"]==b]
        if len(group)!=3 or {x["runtime"] for x in group}!=set(LEVELS):raise ValueError("runtime design imbalance")
        for r in group:
            o=r["observation"];p=o.get("provider",{});t=o.get("runtimeTreatment",{})
            if o["status"]!="OBSERVED_PROVIDER_STARTUP" or t.get("level")!=r["runtime"]:raise ValueError("incomplete treatment")
            cells.append({"block":b,"runtime":r["runtime"],"exitCode":p["exitCode"],
                          "runningAtObservation":p["runningAtObservation"],"bindAttempts":p["hostBindWitness"]["bindAttempts"],
                          "consumerEndpointBindWitness":p["hostBindWitness"]["consumerEndpointBindWitness"],
                          "consumerEndpointListenWitness":p["hostBindWitness"]["consumerEndpointListenWitness"],
                          "pidfilePathEventCount":sum(x["count"] for x in p["pidfileWitness"]["candidatePathEvents"])})
    return {"cells":cells,"claim":"VOLATILE_RUNTIME_SCREEN_ONLY","providerReadyVerified":False}

class Controls(unittest.TestCase):
    def test_schedule(self):
        for target in ("7590","3000"):
            a=schedule(target);self.assertEqual(a,schedule(target))
            self.assertEqual([x["runtime"] for x in a[:3]],list(reversed([x["runtime"] for x in a[3:]])))
    def test_literal_and_empty_var(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            root=P(d);v=root/"var";v.mkdir();f=root/"provider"
            f.write_bytes(b"/var/run/synthetic.pid\x00/other/a.pid\x00")
            self.assertEqual(pid_candidates(f),{"/var/run/synthetic.pid"})
            self.assertEqual(verify_stock_var(root),v)
            (v/"existing").touch()
            with self.assertRaises(ValueError):verify_stock_var(root)
    def test_pidfile_witness(self):
        raw='11 execve("/.cre-qemu-static", ["x"], []) = 0\n11 openat(AT_FDCWD, "/var/run/synthetic.pid", O_WRONLY|O_CREAT, 0600) = -1 ENOENT (No such file or directory)\n11 openat(AT_FDCWD, "/var/run/other.pid", O_RDONLY) = 4\n'
        r=pidfile_facts(raw,"/.cre-qemu-static",{"/var/run/synthetic.pid"})
        self.assertEqual(r["candidatePathEvents"],[{"syscall":"openat","result":"ENOENT","operation":"CREATE","count":1}])
        self.assertNotIn("synthetic",json.dumps(r))
    def test_evaluate_requires_treatments(self):
        with self.assertRaises(ValueError):evaluate([])
        rows=[]
        for c in schedule("7590"):
            rows.append({**c,"observation":{"status":"OBSERVED_PROVIDER_STARTUP","runtimeTreatment":{"level":c["runtime"]},
             "provider":{"exitCode":0,"runningAtObservation":False,"hostBindWitness":{"bindAttempts":0,
             "consumerEndpointBindWitness":False,"consumerEndpointListenWitness":False},"pidfileWitness":{"candidatePathEvents":[]}}}})
        self.assertEqual(len(evaluate(rows)["cells"]),6)
        rows[0]["observation"]["runtimeTreatment"]["level"]="UNKNOWN"
        with self.assertRaises(ValueError):evaluate(rows)

if __name__=="__main__":unittest.main()
