#!/usr/bin/env python3
"""D0f: descendant-aware observation of ordinary provider startup.

Do not infer readiness from parent exit, a bind or a listener. Admit only
tracees descended from the exact observed emulator exec, and refuse ambiguous
lineage/re-exec. Retain no PID, path, raw arguments or protocol data.
"""
import collections,json,pathlib,re,subprocess,sys,tempfile,unittest
from ipc_witness import PATH
from runtime_screen import ERRNOS
from endpoint_context import facts as endpoint_facts

P=pathlib.Path
EXTRA_LINEAGE_TRACE="clone,clone3,fork,vfork,execveat,flock,unlink,unlinkat"
START=re.compile(r"^\s*(\d+)\s+([a-zA-Z0-9_]+)\((.*)<unfinished \.\.\.>\s*$")
RESUME=re.compile(r"^\s*(\d+)\s+<\.\.\. ([a-zA-Z0-9_]+) resumed>(.*)$")
CALL=re.compile(r"^\s*(\d+)\s+([a-zA-Z0-9_]+)\((.*)\)\s+=\s+(-?\d+)(?:\s+([A-Z][A-Z0-9_]+))?")
EXIT=re.compile(r"^\s*(\d+)\s+\+\+\+ (?:exited with|killed by) ")
BIRTHS={"clone","clone3","fork","vfork"}
WATCH=BIRTHS|{"execve","execveat","socket","socketpair","bind","listen","close","dup","dup2","dup3","fcntl","open","openat","creat","flock","unlink","unlinkat"}
ERRNO_NAMES=ERRNOS|{"EADDRINUSE","EINVAL","ENOTSOCK","EAFNOSUPPORT","EAGAIN","ENOSYS","EINTR"}

def parsed(raw):
    pending={};calls=[];exits=[];gaps=0
    for i,line in enumerate(raw.splitlines()):
        if i>=20000:raise ValueError("lineage trace budget")
        m=START.match(line)
        if m:
            pid,name,args=m.groups()
            if pid in pending and (name in WATCH or pending[pid][1] in WATCH):gaps+=1
            pending[pid]=(i,name,args)
            continue
        m=RESUME.match(line)
        if m:
            pid,name,tail=m.groups();old=pending.pop(pid,None)
            if old is None or old[1]!=name:
                if name in WATCH:gaps+=1
                continue
            begin,_,args=old
            line=f"{pid} {name}({args}{tail}"
        else:begin=i
        m=EXIT.match(line)
        if m:exits.append((i,int(m[1])));continue
        m=CALL.match(line)
        if m:
            pid,name,args,ret,err=m.groups()
            if name in WATCH:calls.append((begin,i,int(pid),name,args,int(ret),err))
    gaps+=sum(name in WATCH for _,name,_ in pending.values())
    return calls,exits,gaps

def lineage_facts(raw,qemu,endpoints,pidfiles,rootfs=None,provider=None,closure=()):
    calls,exits,gaps=parsed(raw)
    marker=json.dumps(qemu)+","
    roots=[x for x in calls if x[3]=="execve" and x[4].startswith(marker) and x[5]==0]
    root=roots[0] if len(roots)==1 else None
    r={"exactEmulatorExecCount":len(roots),"lineageComplete":False,"tracePairGaps":gaps,
       "descendantProcesses":0,"descendantThreads":0,"descendantExitWitnesses":0,
       "rootExitWitnesses":0,"unattributedWatchedCalls":0,"matchedPidfileEvents":[],
       "lineageBindResults":{},"matchedEndpointBindResults":{},"matchedEndpointListenCount":0,
       "matchedEndpointBindWitness":False,"matchedEndpointListenWitness":False,
       "serviceReadyVerified":False,"endpointOwnerVerified":False}
    if root is None:return r
    boundary,_,rootpid,*_=root
    cs=[x for x in calls if x[0]>=boundary]
    members={rootpid:boundary};parents={};kind={};ambiguous=False
    # Fixed-point closure handles child calls that appear before resumed clone
    # return. Reject reuse/contradictory birth; never associate by PID alone.
    for _ in range(256):
        changed=False
        for start,end,pid,name,args,ret,err in cs:
            if name not in BIRTHS or ret<=0 or pid not in members or start<members[pid]:continue
            if ret==rootpid:ambiguous=True;continue
            edge=(pid,start,end)
            if ret in parents:
                if parents[ret]!=edge:ambiguous=True
                continue
            parents[ret]=edge;members[ret]=start
            kind[ret]="THREAD" if "CLONE_THREAD" in args else "PROCESS";changed=True
        if not changed:break
        if len(members)>256:raise ValueError("lineage member budget")
    else:ambiguous=True
    r["descendantProcesses"]=sum(x=="PROCESS" for x in kind.values())
    r["descendantThreads"]=sum(x=="THREAD" for x in kind.values())
    r["descendantExitWitnesses"]=len({p for i,p in exits if p in parents and i>=members[p]})
    r["rootExitWitnesses"]=sum(p==rootpid and i>=boundary for i,p in exits)
    reexecs=[x for x in cs if x[2] in members and x[0]>=members[x[2]] and x[3] in ("execve","execveat") and x[5]==0 and x!=root]
    r["descendantOrRootReexecCount"]=len(reexecs)
    r["unattributedWatchedCalls"]=sum(x[2] not in members or x[0]<members[x[2]] for x in cs if x[3] in ("bind","listen","socket","open","openat","creat","unlink","unlinkat"))
    r["lineageComplete"]=not ambiguous and not reexecs and not gaps and not r["unattributedWatchedCalls"]
    # Do not claim complete descriptor tracking across shared file tables.
    # A same-tracee bind/listen sequence is a bounded positive witness.
    binds=collections.Counter();matched=collections.Counter();paths=collections.Counter();bound={};listens=0;observed_binds=[]
    for start,end,pid,name,args,ret,err in sorted(cs,key=lambda x:x[1]):
        if pid not in members or start<members[pid]:continue
        if name in ("open","openat","creat","unlink","unlinkat"):
            p=re.search(r'"([^"\\]{1,2048})"',args)
            if p and p[1] in pidfiles:
                st="SUCCESS" if ret>=0 else err if err in ERRNO_NAMES else "OTHER_FAILURE"
                paths[(name,st,"ROOT" if pid==rootpid else kind[pid])]+=1
        if name in ("bind","listen","close","dup","dup2","dup3","fcntl","socket"):
            first=args.split(",",1)[0].strip()
            if name=="socket" and ret>=0:bound.pop((pid,ret),None);continue
            try:fd=int(first)
            except ValueError:continue
            if name=="close" and ret==0:
                # A cross-thread close may affect shared descriptors. Invalidate
                # all matching FD slots rather than risk a false positive.
                for k in list(bound):
                    if k[1]==fd:bound.pop(k,None)
            elif name in ("dup","dup2","dup3") and ret>=0 or name=="fcntl" and ret>=0 and "F_DUPFD" in args:
                if (pid,fd) in bound:bound[(pid,ret)]=bound[(pid,fd)]
                else:bound.pop((pid,ret),None)
            elif name=="bind":
                st="SUCCESS" if ret==0 else err if err in ERRNO_NAMES else "OTHER_FAILURE"
                binds[st]+=1
                observed_binds.append((args,st,"ROOT" if pid==rootpid else kind[pid]))
                p=PATH.search(args) if re.search(r"\bsa_family=AF_(?:UNIX|LOCAL)\b",args) else None
                if p and p[1] in endpoints:
                    matched[st]+=1
                    if ret==0:bound[(pid,fd)]=p[1]
            elif name=="listen" and ret==0 and (pid,fd) in bound:listens+=1
    r["matchedPidfileEvents"]=[{"syscall":k[0],"result":k[1],"traceeRole":k[2],"count":n} for k,n in sorted(paths.items())]
    r["lineageBindResults"]=dict(binds);r["matchedEndpointBindResults"]=dict(matched)
    r["matchedEndpointListenCount"]=listens
    r["matchedEndpointBindWitness"]=bool(r["lineageComplete"] and matched["SUCCESS"])
    r["matchedEndpointListenWitness"]=bool(r["lineageComplete"] and listens)
    if rootfs is not None and provider is not None:
        r["endpointContext"]=endpoint_facts(rootfs,observed_binds if r["lineageComplete"] else [],endpoints,provider,closure)
        r["endpointContext"]["lineageAdmitted"]=r["lineageComplete"]
    return r

class Controls(unittest.TestCase):
    def fixture(self):
        return ('11 execve("/.cre-qemu-static", ["x"], []) = 0\n'
                '11 clone(child_stack=NULL, flags=SIGCHLD) = 12\n'
                '12 openat(AT_FDCWD, "/var/run/synthetic.pid", O_WRONLY|O_CREAT, 0600) = 3\n'
                '12 socket(AF_UNIX, SOCK_STREAM, 0) = 4\n'
                '12 bind(4, {sa_family=AF_UNIX, sun_path="/synthetic/socket"}, 110) = 0\n'
                '12 listen(4, 5) = 0\n12 +++ exited with 0 +++\n11 +++ exited with 0 +++\n')
    def check(self,s):return lineage_facts(s,"/.cre-qemu-static",{"/synthetic/socket"},{"/var/run/synthetic.pid"})
    def test_descendant_bound(self):
        r=self.check(self.fixture());self.assertTrue(r["lineageComplete"]);self.assertEqual(r["descendantProcesses"],1)
        self.assertTrue(r["matchedEndpointBindWitness"]);self.assertTrue(r["matchedEndpointListenWitness"])
        self.assertEqual(r["matchedPidfileEvents"][0]["traceeRole"],"PROCESS")
        self.assertNotIn("synthetic",json.dumps(r));self.assertFalse(r["serviceReadyVerified"])
    def test_resumed_birth(self):
        s=self.fixture().replace('11 clone(child_stack=NULL, flags=SIGCHLD) = 12\n','11 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>\n').replace('12 +++ exited with 0 +++','11 <... clone resumed>) = 12\n12 +++ exited with 0 +++')
        self.assertTrue(self.check(s)["matchedEndpointListenWitness"])
    def test_unknown_tracee_and_reexec(self):
        for suffix in ('13 socket(AF_UNIX, SOCK_STREAM, 0) = 5\n','12 execve("/other", [], []) = 0\n',
                       '11 clone(child_stack=NULL, flags=SIGCHLD) = 12\n'):
            self.assertFalse(self.check(self.fixture()+suffix)["matchedEndpointBindWitness"])
    def test_close_invalidates(self):
        r=self.check(self.fixture().replace("12 listen","12 close(4) = 0\n12 listen"))
        self.assertTrue(r["matchedEndpointBindWitness"]);self.assertFalse(r["matchedEndpointListenWitness"])
    def test_missing_pair(self):
        self.assertFalse(self.check(self.fixture()+'12 bind(4, <unfinished ...>\n')["lineageComplete"])
    def test_actual_fork_and_bind(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);exe=str(P(sys.executable).resolve());log=root/"trace";sock=root/"socket"
            program="import os,socket,sys\np=os.fork()\nif p==0:\n s=socket.socket(socket.AF_UNIX);s.bind(sys.argv[1]);s.listen(1);s.close();os._exit(0)\nos.waitpid(p,0)"
            cmd=["strace","-f","-q","-s","256","-e","trace=execve,execveat,clone,clone3,fork,vfork,socket,bind,listen,close,dup,dup2,dup3,fcntl","-o",str(log),"--",exe,"-c",program,str(sock)]
            subprocess.run(cmd,check=True,capture_output=True,timeout=10)
            r=lineage_facts(log.read_text(),exe,{str(sock)},set())
            self.assertEqual(r["descendantProcesses"],1);self.assertTrue(r["matchedEndpointBindWitness"]);self.assertTrue(r["matchedEndpointListenWitness"])

if __name__=="__main__":unittest.main()
