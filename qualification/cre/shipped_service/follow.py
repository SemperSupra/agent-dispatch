#!/usr/bin/env python3
"""Real shipped long-running file consumer; fixed fixtures, isolated network, closed evidence."""
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"shipped_executable"))
from experiment import PIN,SIZE,DATA,QEMU
from service import hash_file,stop

NEXT = b"CRE public next record\n"
APPLET_NAMES = ("httpd","tail","inetd","syslogd","nc","logger")
CASES = ("follow-a","follow-b","denied","missing","discarded")
BASE = [QEMU,"-cpu","24KEc","-L","/stock","/stock/bin/busybox"]
ENV = {"PATH":"/usr/bin:/bin","LC_ALL":"C"}


def witness(raw,path,expected):
    rows = raw.splitlines()
    opens = []
    for index,line in enumerate(rows):
        m = re.match(r'^\s*(\d+)\s+(?:open|openat)\(.*?"'+re.escape(path)+r'".*?\)\s+=\s+(-?\d+)(?:\s+([A-Z0-9]+))?',line)
        if m:
            opens.append((index,m[1],int(m[2]),m[3]))
    if len(opens)!=1:
        return "UNRESOLVED",False
    index,pid,fd,err = opens[0]
    if fd<0:
        return err if err in ("EACCES","ENOENT") else "OTHER",False
    if fd<=2:
        return "OTHER",False
    read=write=direct=0
    invalid=False
    for line in rows[index+1:]:
        m = re.match(r'^\s*'+pid+r'\s+(read|readv|pread64|write|writev|sendfile|close|splice|copy_file_range)\((.*?)\)\s+=\s+(-?\d+)',line)
        if not m:
            continue
        op,args,count=m[1],m[2],int(m[3])
        first=re.match(r'^(\d+)(?:,|$)',args)
        if not first:
            continue
        desc=int(first[1])
        if op=="close" and desc==fd and count==0:
            break
        if count<=0:
            continue
        if op in ("read","readv","pread64") and desc==fd:
            read+=count
        elif op in ("write","writev") and desc==1:
            write+=count
            invalid|=write>read
        elif op=="sendfile":
            pair=re.match(r'^(\d+),\s*(\d+),',args)
            if pair and (int(pair[1]),int(pair[2]))==(1,fd):
                direct+=count
            else:
                invalid=True
        elif op in ("splice","copy_file_range"):
            invalid=True
    supported=(read==write==expected and direct==0) or (direct==expected and read==write==0)
    return "NONE",bool(supported and not invalid)


def selftest():
    p="/tmp/fixture.log"
    op=f'7 openat(AT_FDCWD, "{p}", O_RDONLY) = 3\n'
    r='7 read(3, "", 8192) = 22\n'
    w='7 write(1, "", 22) = 22\n'
    cases=((op+r+w,("NONE",True)),(op+w+r,("NONE",False)),
           (op+r.replace("7 read","8 read")+w,("NONE",False)),
           (op+r.replace("read(3","read(4")+w,("NONE",False)),
           (op+'7 sendfile(1, 3, NULL, 22) = 22\n',("NONE",True)),
           (op+'7 sendfile(1, 4, NULL, 22) = 22\n',("NONE",False)),
           (op.replace("= 3","= -1 EACCES"),("EACCES",False)),
           (op.replace("= 3","= -1 ENOENT"),("ENOENT",False)),
           ("",("UNRESOLVED",False)))
    for raw,expected in cases:
        if witness(raw,p,22)!=expected:
            raise ValueError("witness control")
    print("9 follow witness controls passed")
    return 0


def receive(pipe,expected,seconds=5):
    end=time.monotonic()+seconds
    data=b""
    while len(data)<len(expected) and time.monotonic()<end:
        ready,_,_=select.select([pipe],[],[],max(0,end-time.monotonic()))
        if not ready:
            break
        chunk=os.read(pipe.fileno(),len(expected)+1-len(data))
        if not chunk:
            break
        data+=chunk
    return data==expected


def observe():
    if os.geteuid()==0 or set(os.listdir("/sys/class/net"))!={"lo"}:
        raise ValueError("isolation")
    cp=subprocess.run(BASE+["--list"],capture_output=True,timeout=10,env=ENV)
    available={a:a.encode() in cp.stdout.splitlines() for a in APPLET_NAMES} if cp.returncode==0 else None
    doc={"available":available,"loopbackOnly":True,"arms":[]}
    if not available or not available["tail"]:
        print(json.dumps(doc))
        return
    for name in CASES:
        follow=name.startswith("follow") or name=="discarded"
        capture=name!="discarded"
        path=Path("/tmp/"+("fixture.log" if follow else name+".log"))
        path.unlink(missing_ok=True)
        if follow or name=="denied":
            path.write_bytes(DATA)
            path.chmod(0o600 if follow else 0o000)
        trace=Path("/tmp/"+name+".trace")
        cmd=["strace","-f","-qq","-s","0","-e","trace=open,openat,read,readv,pread64,write,writev,sendfile,splice,copy_file_range,close,exit_group",
             "-o",str(trace) if capture else "/dev/null"]+BASE+["tail","-n","+1"]+(["-f"] if follow else [])+[str(path)]
        p=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True,env=ENV)
        first=second=empty=False
        exit_code=None
        try:
            if follow:
                first=receive(p.stdout,DATA)
                if first:
                    # Independent host producer, never a firmware file.
                    with path.open("ab",buffering=0) as f:
                        f.write(NEXT)
                        os.fsync(f.fileno())
                    second=receive(p.stdout,NEXT)
            else:
                try:
                    out,_=p.communicate(timeout=5)
                    exit_code=p.returncode
                    empty=not out
                except subprocess.TimeoutExpired:
                    pass
        finally:
            retired=stop(p)
            p.stdout.close()
        raw=trace.read_text(errors="replace") if capture and trace.is_file() else ""
        err,transfer=witness(raw,str(path),len(DATA)+len(NEXT))
        trace.unlink(missing_ok=True)
        path.unlink(missing_ok=True)
        doc["arms"].append({"case":name,"first":first,"second":second,"empty":empty,
                            "exitCode":exit_code,"capture":capture,"tracePresent":bool(raw),
                            "errno":err,"transfer":transfer,"launcherReaped":retired})
    print(json.dumps(doc,separators=(",",":")))


def verify(work,observed,output,rc,source):
    result={"schemaVersion":1,"experiment":"shipped-follow-process/v1","sourceSha":source,
            "sourceClass":"THIRD_PARTY_ARCHIVE_CANDIDATE","vendorSourceProvenance":"NOT_ESTABLISHED",
            "productAdmission":False,"mutationAuthority":"NONE","classification":"HARNESS_FAILURE","arms":[]}
    try:
        if not re.fullmatch(r"[0-9a-f]{40}",source):
            raise ValueError("source")
        pin=json.loads((work/"pin.json").read_text())
        if set(pin)!={"imageSha256","imageBytes","subjectSha256"} or pin["imageSha256"]!=PIN or pin["imageBytes"]!=SIZE or not re.fullmatch(r"[0-9a-f]{64}",pin["subjectSha256"]):
            raise ValueError("pin")
        if (work/"image").stat().st_size!=SIZE or hash_file(work/"image")!=PIN or hash_file(work/"stock/bin/busybox")!=pin["subjectSha256"]:
            raise ValueError("identity")
        result["identity"]=pin
        result["sandboxExitCode"]=rc
        if rc!=0 or observed.stat().st_size>8192:
            raise ValueError("sandbox")
        doc=json.loads(observed.read_text())
        if set(doc)!={"available","loopbackOnly","arms"} or doc["loopbackOnly"] is not True:
            raise ValueError("document")
        available=doc["available"]
        if available is not None and (set(available)!=set(APPLET_NAMES) or any(type(v)is not bool for v in available.values())):
            raise ValueError("inventory")
        result["available"]=available
        result["loopbackOnly"]=True
        arms=doc["arms"]
        if not available or not available["tail"]:
            if arms!=[]:
                raise ValueError("unexpected arms")
            result["classification"]="APPLET_INVENTORY_UNRESOLVED" if available is None else "APPLET_NOT_AVAILABLE"
        else:
            if not isinstance(arms,list) or len(arms)!=len(CASES):
                raise ValueError("arms")
            bools=("first","second","empty","capture","tracePresent","transfer","launcherReaped")
            safe=[]
            for a,name in zip(arms,CASES):
                if set(a)!={"case","exitCode","errno",*bools} or a["case"]!=name or any(type(a[k])is not bool for k in bools):
                    raise ValueError("arm")
                if a["errno"] not in ("NONE","UNRESOLVED","OTHER","EACCES","ENOENT") or a["capture"]!=(name!="discarded") or (a["exitCode"] is not None and (type(a["exitCode"])is not int or not -255<=a["exitCode"]<=255)):
                    raise ValueError("arm values")
                effect=a["first"] and a["second"]
                observed_effect=effect and a["capture"] and a["tracePresent"] and a["transfer"] and a["errno"]=="NONE"
                err={"denied":"EACCES","missing":"ENOENT"}.get(name)
                refused=err is not None and a["errno"]==err and a["tracePresent"] and a["empty"] and a["exitCode"] not in (None,0)
                status="MATCH" if observed_effect else "REFUSED" if refused else "UNKNOWN"
                expected=status=="MATCH" if name.startswith("follow") else status=="REFUSED" if err else effect and status=="UNKNOWN" and not a["tracePresent"]
                safe.append(dict(a,observation=status,expectedResult=bool(expected and a["launcherReaped"])))
            result["arms"]=safe
            result["classification"]="PASS" if all(a["expectedResult"] for a in safe) else "EXPERIMENT_FAILED"
    except Exception:
        pass
    output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(result["classification"])
    return 0 if result["classification"]=="PASS" else 2


if __name__=="__main__":
    try:
        if sys.argv[1]=="selftest":
            sys.exit(selftest())
        if sys.argv[1]=="observe":
            observe()
            sys.exit(0)
        if sys.argv[1]=="verify":
            sys.exit(verify(Path(sys.argv[2]),Path(sys.argv[3]),Path(sys.argv[4]),int(sys.argv[5]),sys.argv[6]))
    except Exception:
        print("BOUNDED_STAGE_FAILURE",file=sys.stderr)
    sys.exit(3)
