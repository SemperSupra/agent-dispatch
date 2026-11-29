#!/usr/bin/env python3
"""Bounded actual shipped inetd using ONLY a synthetic internal echo service."""
import errno
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"shipped_executable"))
from experiment import PIN,SIZE,QEMU
from service import hash_file,stop

PORT=18080
BASE=[QEMU,"-cpu","24KEc","-L","/stock","/stock/bin/busybox"]
ENV={"PATH":"/usr/bin:/bin","LC_ALL":"C"}
CONFIG="/tmp/cre-echo.conf"
MISSING="/tmp/cre-absent.conf"
PAYLOAD=b"CRE synthetic loopback echo\n"
CASES=("collision","missing","echo-a","echo-b","discarded")
TRACE="open,openat,bind,listen,accept,accept4,close,exit_group"


def facts(raw,path):
    rows=raw.splitlines()
    config="UNRESOLVED"
    config_pids=set()
    bindings=[]
    unexpected=False
    for index,line in enumerate(rows):
        m=re.match(r'^\s*(\d+)\s+(?:open|openat)\(.*?"'+re.escape(path)+r'".*?\)\s+=\s+(-?\d+)(?:\s+([A-Z0-9]+))?',line)
        if m:
            config_pids.add(m[1])
            config="OPENED" if int(m[2])>=0 else "ENOENT" if m[3]=="ENOENT" else "OTHER"
        b=re.match(r'^\s*(\d+)\s+bind\((\d+),\s*\{sa_family=AF_INET,.*?\}\s*,\s*\d+\)\s+=\s+(-?\d+)(?:\s+([A-Z0-9]+))?',line)
        if b:
            if f"sin_port=htons({PORT})" in line and 'sin_addr=inet_addr("127.0.0.1")' in line:
                bindings.append((index,b[1],b[2],int(b[3]),b[4]))
            else:
                unexpected=True
        elif re.match(r'^\s*\d+\s+bind\(\d+,\s*\{sa_family=AF_INET6',line):
            unexpected=True
    result={"config":config,"bind":"UNRESOLVED","listened":False,"accepted":False,
            "unexpectedInetBind":unexpected}
    if len(config_pids)!=1 or len(bindings)!=1 or unexpected:
        return result
    index,pid,fd,rc,err=bindings[0]
    if pid not in config_pids:
        return result
    result["bind"]="OK" if rc==0 else "EADDRINUSE" if err=="EADDRINUSE" else "OTHER"
    if rc!=0:
        return result
    for line in rows[index+1:]:
        if re.match(r'^\s*'+pid+r'\s+close\('+fd+r'\)\s+=\s+0(?:\s|$)',line):
            break
        if re.match(r'^\s*'+pid+r'\s+listen\('+fd+r',.*?\)\s+=\s+0(?:\s|$)',line):
            result["listened"]=True
        elif result["listened"] and re.match(r'^\s*'+pid+r'\s+accept(?:4)?\('+fd+r',.*?\)\s+=\s+\d+(?:\s|$)',line):
            result["accepted"]=True
            break
    return result


def selftest():
    op=f'7 openat(AT_FDCWD, "{CONFIG}", O_RDONLY) = 3\n'
    bind='7 bind(4, {sa_family=AF_INET, sin_port=htons(18080), sin_addr=inet_addr("127.0.0.1")}, 16) = 0\n'
    listen='7 listen(4, 9) = 0\n'
    accept='7 accept(4, NULL, NULL) = 5\n'
    def check(raw,config="OPENED",bound="OK",listened=True,accepted=True,unexpected=False,path=CONFIG):
        assert facts(raw,path)=={"config":config,"bind":bound,"listened":listened,
                                 "accepted":accepted,"unexpectedInetBind":unexpected}
    check(op+bind+listen+accept)
    check(op+bind+listen+accept.replace("accept(4","accept4(4"))
    check(op+bind+listen+accept.replace("7 accept","8 accept"),accepted=False)
    check(op+bind+listen+accept.replace("accept(4","accept(9"),accepted=False)
    check(op+bind+listen+"7 close(4) = 0\n"+accept,accepted=False)
    check(op+bind+accept,listened=False,accepted=False)
    check(op+bind.replace("= 0","= -1 EADDRINUSE"),bound="EADDRINUSE",listened=False,accepted=False)
    check(op.replace(CONFIG,MISSING).replace("= 3","= -1 ENOENT"),config="ENOENT",bound="UNRESOLVED",listened=False,accepted=False,path=MISSING)
    check(op+bind.replace("127.0.0.1","0.0.0.0"),bound="UNRESOLVED",listened=False,accepted=False,unexpected=True)
    check(op+bind+bind+listen+accept,bound="UNRESOLVED",listened=False,accepted=False)
    check("",config="UNRESOLVED",bound="UNRESOLVED",listened=False,accepted=False)
    print("11 bounded inetd witness controls passed")
    return 0


def exchange(proc,positive):
    deadline=time.monotonic()+(5 if positive else 1.5)
    refused=False
    while time.monotonic()<deadline:
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            try:
                s.connect(("127.0.0.1",PORT))
            except OSError as e:
                refused|=e.errno==errno.ECONNREFUSED
                if proc.poll() is not None:
                    break
                time.sleep(0.05)
                continue
            if not positive:
                return "UNEXPECTED_CONNECT"
            try:
                s.sendall(PAYLOAD)
                s.shutdown(socket.SHUT_WR)
                data=b""
                while len(data)<=len(PAYLOAD):
                    chunk=s.recv(len(PAYLOAD)+1-len(data))
                    if not chunk:
                        return "EXACT" if data==PAYLOAD else "OTHER"
                    data+=chunk
                return "OTHER"
            except OSError:
                return "OTHER"
    return "REFUSED" if refused else "UNRESOLVED"


def observe():
    if os.geteuid()==0 or set(os.listdir("/sys/class/net"))!={"lo"}:
        raise ValueError("isolation")
    # Both service database locations are synthetic read-only overlays in this sandbox.
    if Path("/etc/services").read_bytes()!=b"echo 18080/tcp\n":
        raise ValueError("fixture database")
    if Path("/stock/etc/services").is_file() and Path("/stock/etc/services").read_bytes()!=b"echo 18080/tcp\n":
        raise ValueError("guest fixture database")
    Path(CONFIG).write_text("127.0.0.1:echo stream tcp nowait root internal\n")
    if Path(MISSING).exists():
        raise ValueError("negative fixture")
    doc={"loopbackOnly":True,"arms":[]}
    for name in CASES:
        collision=name=="collision"
        positive=name in ("echo-a","echo-b","discarded")
        capture=name!="discarded"
        trace=Path("/tmp")/(name+".trace")
        path=MISSING if name=="missing" else CONFIG
        blocker=None
        if collision:
            blocker=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            blocker.bind(("127.0.0.1",PORT))  # Independent bound but not listening socket.
        command=["strace","-f","-qq","-s","128","-e","trace="+TRACE,"-o",
                 str(trace) if capture else "/dev/null"]+BASE+["inetd","-f","-e",path]
        p=subprocess.Popen(command,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                           start_new_session=True,env=ENV)
        try:
            client=exchange(p,positive)
        finally:
            retired=stop(p)
            if blocker is not None:
                blocker.close()
        raw=trace.read_text(errors="replace") if capture and trace.is_file() else ""
        observed=facts(raw,path)
        trace.unlink(missing_ok=True)
        doc["arms"].append(dict(observed,case=name,client=client,capture=capture,
                                tracePresent=bool(raw),launcherReaped=retired))
    print(json.dumps(doc,separators=(",",":")))


def verify(work,observed,output,rc,source):
    result={"schemaVersion":1,"experiment":"shipped-inetd-loopback/v1","sourceSha":source,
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
        if set(doc)!={"loopbackOnly","arms"} or doc["loopbackOnly"] is not True:
            raise ValueError("document")
        result["loopbackOnly"]=True
        result["configuration"]="SYNTHETIC_INTERNAL_ECHO"
        arms=doc["arms"]
        if not isinstance(arms,list) or len(arms)!=len(CASES):
            raise ValueError("arms")
        bools=("listened","accepted","unexpectedInetBind","capture","tracePresent","launcherReaped")
        # Validate the whole cohort BEFORE any semantic classification.
        for a,name in zip(arms,CASES):
            if set(a)!={"case","config","bind","client",*bools} or a["case"]!=name or any(type(a[k])is not bool for k in bools):
                raise ValueError("arm")
            if (a["config"] not in ("OPENED","ENOENT","OTHER","UNRESOLVED") or
                a["bind"] not in ("OK","EADDRINUSE","OTHER","UNRESOLVED") or
                a["client"] not in ("EXACT","OTHER","REFUSED","UNRESOLVED","UNEXPECTED_CONNECT") or
                a["capture"]!=(name!="discarded")):
                raise ValueError("arm values")
            if (not a["capture"] and a["tracePresent"] or a["accepted"] and not a["listened"] or
                a["listened"] and a["bind"]!="OK"):
                raise ValueError("inconsistent arm")
        safe=[]
        for a,name in zip(arms,CASES):
            witness=a["capture"] and a["tracePresent"] and not a["unexpectedInetBind"]
            effect=a["client"]=="EXACT"
            match=witness and effect and a["config"]=="OPENED" and a["bind"]=="OK" and a["listened"] and a["accepted"]
            denied=(witness and a["client"]=="REFUSED" and not a["accepted"] and
                    ((name=="collision" and a["config"]=="OPENED" and a["bind"]=="EADDRINUSE") or
                     (name=="missing" and a["config"]=="ENOENT" and a["bind"]=="UNRESOLVED")))
            status="MATCH" if match else "REFUSED" if denied else "UNKNOWN"
            expected=(status=="REFUSED" if name in ("collision","missing") else
                      status=="MATCH" if name.startswith("echo-") else
                      effect and status=="UNKNOWN" and not a["tracePresent"])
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
