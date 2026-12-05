#!/usr/bin/env python3
"""Independent host/guest socket witness. Only fixed aggregate facts leave scratch.

No payload decoding, protocol emulation, provider launch or trust changes.
Names and endpoint paths are retained only in disposable process memory.
"""
import collections,errno,json,os,pathlib,re,stat,subprocess,sys,tempfile,unittest
from loader import contained_regular,resolve_guest,elf_identity,machine_matches
from census import digest,MAX_ENTRIES,MAX_FILE

P=pathlib.Path
HOST_LINE=re.compile(r"^\s*(\d+)\s+(socket|connect|close|dup|dup2|dup3|fcntl)\((.*)\)\s+=\s+(-?\d+)(?:\s+([A-Z][A-Z0-9_]+))?")
GUEST_LINE=re.compile(r"^\s*(\d+)\s+connect\((\d+),.*\)\s+=\s+(-?\d+)(?:\s+errno=(\d+))?")
PATH=re.compile(r'\bsun_path="(/[A-Za-z0-9_./+-]{1,103})"(?=[,}])')
ALLOW_ERRNO={"ENOENT","ECONNREFUSED","EACCES","EPERM","EAGAIN","EINPROGRESS","EINVAL","ENOTSOCK","ETIMEDOUT"}
MAX_LINES=20000

def guest_connects(raw):
    rows=[]
    for line in raw.splitlines():
        m=GUEST_LINE.match(line)
        if m:
            pid,fd,ret,err=m.groups()
            rows.append((int(pid),int(fd),"SUCCESS" if int(ret)==0 else "ENOENT" if err=="2" else "OTHER"))
    return rows

def host_connects(raw,exe):
    """Observe only one tracee after successful, exact exec of QEMU. Refuse gaps."""
    marker=re.compile(r"^\s*(\d+)\s+execve\("+re.escape(json.dumps(exe))+r",.*\)\s+=\s+0\s*$")
    producer=None;rows=[];fds={};opens=0;gaps=0;foreign=0;retired=0
    for i,line in enumerate(raw.splitlines()):
        if i>=MAX_LINES:raise ValueError("trace line budget")
        m=marker.match(line)
        if m:
            if producer is not None:raise ValueError("multiple target execs")
            producer=int(m[1]);fds={}
            continue
        if producer is None:continue
        if "+++ exited with" in line or "+++ killed by" in line:
            if line.lstrip().startswith(str(producer)+" "):retired+=1
        if "<unfinished ...>" in line or "resumed>" in line:
            gaps+=1;continue
        m=HOST_LINE.match(line)
        if not m:continue
        pid,name,args,ret,err=m.groups();pid=int(pid);ret=int(ret)
        if pid!=producer:
            if name in ("connect","socket"):foreign+=1
            continue
        if name=="socket" and ret>=0:
            fds[ret]="UNIX" if args.split(",",1)[0].strip() in ("AF_UNIX","AF_LOCAL") else "OTHER"
            opens+=1
        elif name=="close" and ret==0:
            try:fds.pop(int(args.split(",",1)[0]),None)
            except ValueError:gaps+=1
        elif name in ("dup","dup2","dup3") and ret>=0:
            try:fds[ret]=fds.get(int(args.split(",",1)[0]),"UNKNOWN")
            except ValueError:gaps+=1
        elif name=="fcntl" and ret>=0 and "F_DUPFD" in args:
            try:fds[ret]=fds.get(int(args.split(",",1)[0]),"UNKNOWN")
            except ValueError:gaps+=1
        elif name=="connect":
            try:fd=int(args.split(",",1)[0])
            except ValueError:gaps+=1;continue
            addr="UNIX" if re.search(r"\bsa_family=AF_(?:UNIX|LOCAL)\b",args) else "OTHER"
            p=PATH.search(args) if addr=="UNIX" else None
            endpoint=p[1] if p and not any(x in (".","..") for x in p[1].split("/")) else None
            state="SUCCESS" if ret==0 else err if err in ALLOW_ERRNO else "OTHER"
            rows.append((fd,state,addr,fds.get(fd,"UNKNOWN"),endpoint))
    return producer,rows,{"targetExecObserved":producer is not None,"socketCreates":opens,
                         "foreignSocketOrConnectLines":foreign,"unfinishedOrResumedLines":gaps,
                         "targetExitWitnesses":retired}

def classify_root(root,endpoints,mesh):
    """Bounded static association, not proof of provider ownership or readiness."""
    providers=[];units=[];entries=0
    for folder,dirs,files in os.walk(root,followlinks=False):
        dirs[:]=sorted(n for n in dirs if not (P(folder)/n).is_symlink())
        for name in sorted(files):
            entries+=1
            if entries>MAX_ENTRIES:raise ValueError("entry budget")
            p=P(folder)/name
            if p.is_symlink() or not p.is_file():continue
            if name=="avmipcd":providers.append(p)
            if name=="avmipcd.service":units.append(p)
    result={"avmipcdRegularCandidates":len(providers),"avmipcdUnitCandidates":len(units),
            "candidateAbiMatched":False,"endpointLiteralMatches":0,"unitEntrypointMatched":False,
            "providerOwnershipVerified":False}
    if len(providers)==1:
        p=providers[0]
        if p.stat().st_size<=MAX_FILE and machine_matches(elf_identity(p),elf_identity(mesh)):
            result["candidateAbiMatched"]=True
            result["candidateSha256"]=digest(p)
            data=p.read_bytes()
            # Exact NUL-terminated literal only; may be a client or server reference.
            result["endpointLiteralMatches"]=sum((e.encode("ascii")+b"\0") in data for e in endpoints)
            if len(units)==1 and units[0].stat().st_size<=65536:
                u=units[0]
                text=u.read_text(encoding="utf-8",errors="strict")
                import shlex
                section=None;execs=[]
                for l in text.splitlines():
                    l=l.strip()
                    if l.startswith("[") and l.endswith("]"):section=l[1:-1]
                    elif section=="Service" and l.startswith("ExecStart="):execs.append(l.split("=",1)[1])
                if len(execs)==1:
                    args=shlex.split(execs[0])
                    if args and args[0].startswith("/"):
                        try:
                            entry,_=contained_regular(root,args[0])
                            result["unitEntrypointMatched"]=entry==p
                            result["unitArgumentCount"]=len(args)-1
                            result["unitSha256"]=digest(u)
                        except (OSError,ValueError):pass
    parent=collections.Counter()
    for e in endpoints:
        try:
            p,_=resolve_guest(root,str(P(e).parent))
            parent["PARENT_PRESENT_DIRECTORY" if stat.S_ISDIR(p.lstat().st_mode) else "PARENT_NOT_DIRECTORY"]+=1
        except FileNotFoundError:parent["PARENT_ABSENT"]+=1
        except (OSError,ValueError):parent["PARENT_UNKNOWN"]+=1
    result["endpointParentStates"]=dict(parent)
    return result

def compare(guest,host,exe,root=None,mesh=None):
    g=guest_connects(guest);pid,h,scope=host_connects(host,exe)
    endpoints={x[4] for x in h if x[4] is not None}
    comparable=bool(g and h and len({x[0] for x in g})==1 and scope["targetExecObserved"] and
                    not scope["foreignSocketOrConnectLines"] and not scope["unfinishedOrResumedLines"])
    match=comparable and [(fd,state) for _,fd,state in g]==[(fd,state) for fd,state,_,_,_ in h]
    r={**scope,"guestConnects":len(g),"hostConnects":len(h),
       "hostFamilies":dict(collections.Counter(x[2] for x in h)),
       "hostFdFamilies":dict(collections.Counter(x[3] for x in h)),
       "hostConnectResults":dict(collections.Counter(x[1] for x in h)),
       "distinctDecodedUnixEndpoints":len(endpoints),
       "decodedUnixEndpointCalls":sum(x[4] is not None for x in h),
       "orderedFdAndCoarseResultMatch":bool(match),
       "claim":"ORDERED_FD_RESULT_CONCORDANCE" if match else "UNKNOWN",
       "endpointOwnerVerified":False}
    if root is not None and mesh is not None:r["candidateProvider"]=classify_root(root,endpoints,mesh)
    return r

class Controls(unittest.TestCase):
    def fixture(self):
        host='11 execve("/.cre-qemu-static", ["x"], []) = 0\n11 socket(AF_UNIX, SOCK_STREAM, 0) = 3\n11 connect(3, {sa_family=AF_UNIX, sun_path="/synthetic/socket"}, 110) = -1 ENOENT (No such file or directory)\n11 close(3) = 0\n'
        guest='11 connect(3,0x1234,110) = -1 errno=2 (missing)\n'
        return guest,host
    def test_exact_concordance(self):
        g,h=self.fixture();r=compare(g,h,"/.cre-qemu-static")
        self.assertTrue(r["orderedFdAndCoarseResultMatch"])
        self.assertEqual(r["distinctDecodedUnixEndpoints"],1)
        self.assertEqual(r["hostFdFamilies"],{"UNIX":1})
        self.assertNotIn("synthetic",json.dumps(r))
    def test_fd_mismatch_and_trace_loss(self):
        g,h=self.fixture()
        for a,b in [(g.replace("connect(3","connect(4"),h),(g,h.splitlines()[0]),("",h),(g,h+"11 connect(3, <unfinished ...>\n")]:
            self.assertFalse(compare(a,b,"/.cre-qemu-static")["orderedFdAndCoarseResultMatch"])
    def test_foreign_tracee(self):
        g,h=self.fixture()
        self.assertFalse(compare(g,h+"12 socket(AF_UNIX, SOCK_STREAM, 0) = 4\n","/.cre-qemu-static")["orderedFdAndCoarseResultMatch"])
    def test_fd_retirement(self):
        g,h=self.fixture();r=compare(g,h.replace("11 connect","11 close(3) = 0\n11 connect"),"/.cre-qemu-static")
        self.assertEqual(r["hostFdFamilies"],{"UNKNOWN":1})
    def test_no_guess_for_unrecognized_address(self):
        g,h=self.fixture();r=compare(g,h.replace('"/synthetic/socket"','@"/synthetic/socket"'),"/.cre-qemu-static")
        self.assertEqual(r["distinctDecodedUnixEndpoints"],0)
    def test_actual_host_socket_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);log=root/"trace";exe=str(P(sys.executable).resolve())
            cmd=["strace","-f","-qq","-s","256","-e","trace=execve,socket,connect,close,dup,dup2,dup3,fcntl","-o",str(log),"--",exe,"-c",
                 "import socket,sys; s=socket.socket(socket.AF_UNIX); r=s.connect_ex(sys.argv[1]); s.close(); assert r==2",str(root/"absent")]
            p=subprocess.run(cmd,capture_output=True,timeout=10)
            self.assertEqual(p.returncode,0)
            pid,rows,scope=host_connects(log.read_text(),exe)
            self.assertTrue(scope["targetExecObserved"])
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0][1:4],("ENOENT","UNIX","UNIX"))

if __name__=="__main__":unittest.main()
