#!/usr/bin/env python3
"""Actual target ARM userspace plus two independent synthetic QEMU system guests."""
import hashlib, json, os, pathlib, pwd, re, signal, socket, struct
import subprocess, sys, tempfile, time
from lab import acquire, sha, PORT, RELEASE, PEERS, run

SCRIPT=str(pathlib.Path(__file__).resolve())
W="192.0.2.3"
STAGES=(("baseline",True,True,True),("partition",False,True,True),
        ("recovery",True,True,True),("selective",True,False,True),
        ("final",True,True,True))
ROLES=("a","b")

def read_tcp(path):
    events=set()
    with path.open("rb") as f:
        h=f.read(24)
        if len(h)!=24:raise ValueError("pcap header")
        end={b"\xd4\xc3\xb2\xa1":"<",b"\xa1\xb2\xc3\xd4":">",b"\x4d\x3c\xb2\xa1":"<",b"\xa1\xb2\x3c\x4d":">"}.get(h[:4])
        if not end:raise ValueError("pcap magic")
        major,minor=struct.unpack(end+"HH",h[4:8])
        snap,link=struct.unpack(end+"II",h[16:24])
        if (major,minor,link)!=(2,4,1) or not 1<=snap<=262144:raise ValueError("pcap format")
        for _ in range(10000):
            h=f.read(16)
            if not h:return events
            if len(h)!=16:raise ValueError("pcap record")
            _,_,n,orig=struct.unpack(end+"IIII",h)
            if n>min(snap,65536) or orig<n:raise ValueError("frame length")
            p=f.read(n)
            if len(p)!=n:raise ValueError("frame truncation")
            if n!=orig or n<54 or p[12:14]!=b"\x08\x00" or p[14]>>4!=4 or p[23]!=6:continue
            ihl=(p[14]&15)*4
            total,=struct.unpack_from("!H",p,16)
            frag,=struct.unpack_from("!H",p,20)
            t=14+ihl
            if ihl<20 or total<ihl+20 or 14+total>n or frag&0x3fff:continue
            thl=(p[t+12]>>4)*4
            if thl<20 or total<ihl+thl:continue
            src,dst=socket.inet_ntoa(p[26:30]),socket.inet_ntoa(p[30:34])
            sport,dport,seq,ack=struct.unpack_from("!HHII",p,t)
            payload=p[t+thl:14+total]
            if not payload or len(payload)>96:continue
            if (src==W and dst in PEERS.values() and dport==PORT) or (dst==W and src in PEERS.values() and sport==PORT):
                events.add((src,dst,sport,dport,seq,ack,payload))
        if f.read(1):raise ValueError("pcap budget")
    return events

def flow_match(source,peer,role,token):
    common=source&peer
    reply=b"echo:"+role.encode()+b":"+token
    for s,d,sp,dp,seq,ack,p in common:
        if s!=W or d!=PEERS[role] or dp!=PORT or p!=token:continue
        for rs,rd,rsp,rdp,rseq,rack,rp in common:
            if (rs,rd,rsp,rdp)==(d,s,dp,sp) and rp==reply:
                if rack in ((seq+len(token))&0xffffffff,(seq+len(token)+1)&0xffffffff):
                    return True
    return False

def no_peer_payload(events,role,token):
    reply=b"echo:"+role.encode()+b":"+token
    return not any(e[-1] in (token,reply) for e in events)

def capture_complete(events):
    # This is a producer flush barrier, not a substitute for dual-vantage proof.
    for stage,wup,aup,bup in STAGES:
        for role,peer_up in (("a",aup),("b",bup)):
            if not (wup and peer_up):continue
            token=(stage+"-"+role+"\n").encode()
            if not flow_match(events,events,role,token):return False
    return True

def wait_capture(path,proc,timeout=4):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        if proc.poll() is not None:return False
        try:
            if capture_complete(read_tcp(path)):return True
        except (OSError,ValueError):
            pass  # A producer may be between writing a record header and bytes.
        time.sleep(.05)
    return False

def read_log(p):
    return p.read_text(errors="replace") if p.exists() else ""

def await_text(path,pattern,proc,timeout=40):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        log=read_log(path)
        if pattern in log:return log
        if proc.poll() is not None or "GUEST_FAIL" in log:break
        time.sleep(.05)
    raise RuntimeError("missing witness "+pattern+" "+read_log(path)[-700:])

def ledger(root,role):
    return re.findall(r"PEER_EFFECT role="+role+r" token=([a-z]+-"+role+r")",read_log(root/(role+".serial")))

def execute(guest,build,root,uid,gid):
    ns={"s":"hvms","w":"hvmw"}
    taps={"a":"hvmta","b":"hvmtb"}
    procs={};opened=[];created=[];checks={};rows=[];tcp=None
    def ip(*a):return run("ip",*a,text=True).stdout.strip()
    def priv(which,*args):
        return ["ip","netns","exec",ns[which],"setpriv","--reuid",uid,"--regid",gid,
                "--clear-groups","--no-new-privs","--bounding-set=-all","--inh-caps=-all","--ambient-caps=-all",*args]
    def open_log(p):
        f=p.open("wb");opened.append(f);return f
    def arm(*args,inp=b"",deadline=6):
        cmd=priv("w","/usr/bin/qemu-arm","-L",str(guest),str(guest/"bin/busybox"),*args)
        try:
            p=subprocess.run(cmd,input=inp,capture_output=True,timeout=deadline)
            return p.returncode,p.stdout,p.stderr
        except subprocess.TimeoutExpired as e:
            return "TIMEOUT",e.stdout or b"",e.stderr or b""
    def set_port(name,up):
        ip("-n",ns["s"],"link","set",name,"up" if up else "down")
        value=json.loads(ip("-n",ns["s"],"-j","link","show",name))[0]
        return ("UP" in value["flags"])==up
    try:
        for n in ns.values():ip("netns","add",n);created.append(n)
        ip("-n",ns["s"],"link","add","br0","type","bridge")
        ip("-n",ns["s"],"link","set","br0","up")
        ip("link","add","hvmhw","type","veth","peer","name","hvmdw")
        ip("link","set","hvmhw","netns",ns["s"])
        ip("link","set","hvmdw","netns",ns["w"])
        ip("-n",ns["s"],"link","set","hvmhw","master","br0")
        ip("-n",ns["s"],"link","set","hvmhw","up")
        ip("-n",ns["w"],"link","set","hvmdw","name","eth0")
        ip("-n",ns["w"],"addr","add",W+"/24","dev","eth0")
        ip("-n",ns["w"],"link","set","eth0","up")
        ip("-n",ns["w"],"link","set","lo","up")
        for tap in taps.values():
            ip("netns","exec",ns["s"],"ip","tuntap","add","dev",tap,"mode","tap","user",uid)
            ip("-n",ns["s"],"link","set",tap,"master","br0")
            ip("-n",ns["s"],"link","set",tap,"up")
        for r in ns:
            checks[r+"NoIPv4Default"]=ip("-n",ns[r],"route","show","default")==""
            checks[r+"NoIPv6Default"]=ip("-n",ns[r],"-6","route","show","default")==""
        checks["exactThreeSwitchPorts"]=len(ip("-n",ns["s"],"-o","link","show","master","br0").splitlines())==3
        code,out,err=arm("nc","--help")
        checks["armApplet"]=code==0 and b"Usage: nc" in out+err
        for role,i in (("a",1),("b",2)):
            args=["qemu-system-x86_64","-no-user-config","-nodefaults","-machine","q35,accel=tcg",
                  "-m","512","-smp","1","-display","none","-monitor","none","-no-reboot",
                  "-kernel",str(build/"kernel"),"-initrd",str(build/"initramfs.gz"),
                  "-append","console=ttyS0 rdinit=/init quiet panic=1 net.ifnames=0 ipv6.disable=1 labrole="+role,
                  "-serial","stdio","-netdev","tap,id=link,ifname="+taps[role]+",script=no,downscript=no",
                  "-device","virtio-net-pci,netdev=link,mac=02:00:00:00:00:0"+str(i),
                  "-object","filter-dump,id=cap,netdev=link,file="+str(root/(role+".pcap"))]
            p=subprocess.Popen(priv("s",*args),stdin=subprocess.PIPE,
                 stdout=open_log(root/(role+".serial")),stderr=open_log(root/(role+".qemu")))
            procs[role]=p
        checks["distinctSystemGuests"]=procs["a"].pid!=procs["b"].pid
        for role in ROLES:
            log=await_text(root/(role+".serial"),"PEER_READY role="+role,procs[role])
            checks[role+"GuestReady"]="GUEST_READY role="+role in log and "default_route=none" in log
            checks[role+"RouteGuard"]="GUEST_ROUTE_GUARD_PASS role="+role in log
        capture_log=root/"arm-capture.log"
        tcp=subprocess.Popen(["ip","netns","exec",ns["w"],"tcpdump","--immediate-mode","-p","-U","-n","-s","0","-i","eth0",
                              "-Z",pwd.getpwuid(int(uid)).pw_name,"-w",str(root/"w.pcap"),"tcp","port",str(PORT)],
                              stdout=subprocess.DEVNULL,stderr=open_log(capture_log))
        await_text(capture_log,"listening on eth0",tcp,10)
        checks["captureReady"]=True
        for stage,wup,aup,bup in STAGES:
            checks[stage+"ActuatorReadback"]=all([set_port("hvmhw",wup),set_port(taps["a"],aup),set_port(taps["b"],bup)])
            for role,peer_up in (("a",aup),("b",bup)):
                expected=wup and peer_up
                token=(stage+"-"+role+"\n").encode()
                before=ledger(root,role);start=time.monotonic()
                code,out,err=arm("nc",PEERS[role],str(PORT),inp=token)
                elapsed=round((time.monotonic()-start)*1000)
                if expected:
                    await_text(root/(role+".serial"),"PEER_EFFECT role="+role+" token="+token.decode().strip(),procs[role],3)
                after=ledger(root,role)
                checks[stage+role+"Outcome"]=(code==0 and out==b"echo:"+role.encode()+b":"+token) if expected else (code!=0 and not out)
                checks[stage+role+"Effect"]=after==(before+[token.decode().strip()] if expected else before)
                rows.append(dict(stage=stage,peer=role,expectedReachable=expected,code=code,elapsedMs=elapsed))
                print("MIXED_PHASE",stage,role,expected,code,elapsed,"reply",len(out),"ledger",len(after),flush=True)
        for role in ROLES:
            expected=[stage+"-"+role for stage,wup,aup,bup in STAGES if wup and (aup if role=="a" else bup)]
            checks[role+"ExactLedger"]=ledger(root,role)==expected
        checks["captureDrainBeforeRetire"]=wait_capture(root/"w.pcap",tcp)
        for role in ROLES:
            procs[role].stdin.write(b"retire\n");procs[role].stdin.flush()
        for role in ROLES:
            await_text(root/(role+".serial"),"GUEST_SHUTDOWN role="+role,procs[role],15)
            checks[role+"Retired"]=procs[role].wait(timeout=15)==0
        tcp.send_signal(signal.SIGINT)
        checks["captureRetiredNoKernelDrops"]=tcp.wait(timeout=10)==0 and "0 packets dropped by kernel" in read_log(capture_log)
        captures={r:read_tcp(root/(r+".pcap")) for r in ("a","b","w")}
        for r in captures:checks[r+"CaptureHasPayloads"]=bool(captures[r])
        for stage,wup,aup,bup in STAGES:
            for role,peer_up in (("a",aup),("b",bup)):
                token=(stage+"-"+role+"\n").encode()
                checks[stage+role+"PacketEvidence"]=flow_match(captures["w"],captures[role],role,token) if wup and peer_up else no_peer_payload(captures[role],role,token)
                if not checks[stage+role+"PacketEvidence"]:
                    reply=b"echo:"+role.encode()+b":"+token
                    a={e for e in captures["w"] if e[-1] in (token,reply)}
                    b={e for e in captures[role] if e[-1] in (token,reply)}
                    print("MIXED_CAPTURE_COUNTS",stage,role,"arm",len(a),"peer",len(b),"common",len(a&b),flush=True)
    except Exception as e:
        print("MIXED_BLOCKED",type(e).__name__,str(e)[:1000],flush=True)
        for role in ROLES:
            for suffix in (".serial",".qemu"):
                print("MIXED_DIAGNOSTIC",role,suffix,read_log(root/(role+suffix))[-1200:])
        print("MIXED_CAPTURE_DIAGNOSTIC",read_log(root/"arm-capture.log")[-500:])
    finally:
        if tcp is not None and tcp.poll() is None:
            tcp.send_signal(signal.SIGINT)
            try:tcp.wait(timeout=5)
            except subprocess.TimeoutExpired:tcp.kill();tcp.wait(timeout=5)
        for p in procs.values():
            if p.poll() is None:p.kill();p.wait(timeout=5)
            p.stdin.close()
        for f in opened:f.close()
        for n in reversed(created):subprocess.run(["ip","netns","del",n],capture_output=True,timeout=10)
        subprocess.run(["ip","link","del","hvmhw"],capture_output=True,timeout=5)
    print("MIXED_CHECKS",sum(checks.values()),len(checks),json.dumps(checks,sort_keys=True),flush=True)
    return dict(checks=checks,phases=rows)

def main(out,build):
    result=dict(schema="public.mixed-system-arm-userspace/v1",release=RELEASE,
                wholeWrtDevice=False,originalAvmFirmware=False,nativeMesh=False,
                creProductAdapter=False,physicalInterop=False)
    try:
        with tempfile.TemporaryDirectory(prefix="mixed-system-arm-") as d:
            root=pathlib.Path(d);guest=acquire(root,result)
            for name in ("kernel","initramfs.gz"):
                result[name+"Sha256"]=sha((build/name).read_bytes())
            p=run("sudo",sys.executable,SCRIPT,"lab",str(guest),str(build),str(root),
                  str(os.getuid()),str(os.getgid()),timeout=150,text=True)
            print(p.stdout)
            reports=[l[len("MIXED_REPORT "):] for l in p.stdout.splitlines() if l.startswith("MIXED_REPORT ")]
            if len(reports)!=1:raise RuntimeError("missing mixed report")
            result.update(json.loads(reports[0]))
    except subprocess.CalledProcessError as e:
        print("MIXED_FAILED",str(e.stdout)[-1500:],str(e.stderr)[-1000:]);result["error"]=type(e).__name__
    except Exception as e:
        print("MIXED_MAIN_BLOCKED",type(e).__name__,str(e)[:300]);result["error"]=type(e).__name__
    checks=result.get("checks",{})
    result["passedChecks"]=sum(checks.values());result["executedChecks"]=len(checks)
    result["qualification"]="PASS" if len(checks)==56 and all(checks.values()) else "NOT_QUALIFIED"
    out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("MIXED_SYSTEM_ARM",result["qualification"],result["passedChecks"],result["executedChecks"],flush=True)
    return 0 if result["qualification"]=="PASS" else 2

if __name__=="__main__":
    if sys.argv[1]=="lab":
        print("MIXED_REPORT",json.dumps(execute(*map(pathlib.Path,sys.argv[2:5]),*sys.argv[5:])))
    else:raise SystemExit(main(pathlib.Path(sys.argv[1]),pathlib.Path(sys.argv[2])))
