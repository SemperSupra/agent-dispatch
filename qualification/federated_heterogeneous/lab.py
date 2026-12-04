#!/usr/bin/env python3
"""Pinned OpenWrt target userspace, two independent synthetic Linux peers.
Real ARM executable under QEMU user-mode; no whole-device, radio or Mesh claims.
"""
import hashlib, io, json, os, pathlib, re, select, socket, struct
import subprocess, sys, tarfile, tempfile, time
from urllib.request import Request, urlopen

RELEASE="25.12.5"
NAME="openwrt-25.12.5-mvebu-cortexa9-linksys_wrt3200acm-squashfs-sysupgrade.bin"
BASE="https://downloads.openwrt.org/releases/25.12.5/targets/mvebu/cortexa9/"
PIN="18664e873559ce97af43aa67625b32930550b39e8de331fe35a31cfcd469be30"
PORT=29491
PEERS={"a":"192.0.2.1","b":"192.0.2.2"}
SCRIPT=str(pathlib.Path(__file__).resolve())

def sha(data):return hashlib.sha256(data).hexdigest()

def get(url,limit):
    with urlopen(Request(url,headers={"User-Agent":"isolated-openwrt-userspace-qualification/1"}),timeout=45) as r:
        if not r.geturl().startswith("https://downloads.openwrt.org/"):
            raise ValueError("unexpected origin")
        data=r.read(limit+1)
    if not data or len(data)>limit:raise ValueError("download bound")
    return data

def run(*args,timeout=10,**kw):
    return subprocess.run(args,capture_output=True,check=True,timeout=timeout,**kw)

def acquire(root,receipt):
    manifest=get(BASE+"sha256sums",500_000)
    rows=[line.split() for line in manifest.decode().splitlines()]
    pins=[r[0] for r in rows if len(r)==2 and r[1].lstrip("*./")==NAME]
    if pins!=[PIN]:raise ValueError("release checksum pin mismatch")
    image=get(BASE+NAME,80_000_000)
    if sha(image)!=PIN:raise ValueError("image pin mismatch")
    receipt.update(imageSha256=PIN,imageBytes=len(image),checksumListSha256=sha(manifest))
    with tarfile.open(fileobj=io.BytesIO(image),mode="r:*") as archive:
        members=archive.getmembers()
        if len(members)>30:raise ValueError("tar member bound")
        roots=[m for m in members if m.isfile() and re.search(r"/root(?:fs)?$",m.name)]
        if len(roots)!=1 or roots[0].size>80_000_000:raise ValueError("root member")
        payload=archive.extractfile(roots[0]).read(80_000_001)
    if payload[:4]!=b"hsqs" or len(payload)!=roots[0].size:raise ValueError("squashfs identity")
    receipt["rootfsSha256"]=sha(payload)
    fs=root/"rootfs.squashfs";fs.write_bytes(payload)
    guest=root/"guest"
    # Exact pinned distribution, unprivileged extraction only to disposable scratch.
    # Do not unpack the tar, boot the target, run init scripts, or extract radio firmware.
    run("unsquashfs","-no-xattrs","-no-progress","-d",str(guest),str(fs),
        "bin/busybox","lib/ld-musl-armhf.so.1","lib/libc.so","lib/libgcc_s.so.1",
        timeout=45)
    fs.unlink()
    binary=guest/"bin/busybox"
    if binary.is_symlink() or not binary.is_file():raise ValueError("busybox not regular")
    data=binary.read_bytes()
    if data[:6]!=b"\x7fELF\x01\x01" or len(data)<52 or struct.unpack_from("<H",data,18)[0]!=40:
        raise ValueError("not ARM ELF32 little endian")
    receipt["busyboxSha256"]=sha(data);receipt["busyboxBytes"]=len(data)
    receipt["elfMachine"]=40
    elf=run("readelf","-l","-d",str(binary),text=True).stdout
    interpreters=re.findall(r"Requesting program interpreter:\s*([^\]]+)",elf)
    receipt["interpreter"]=interpreters[0] if interpreters else None
    if interpreters:
        if interpreters!=["/lib/ld-musl-armhf.so.1"]:raise ValueError("unexpected interpreter")
        loader=guest/interpreters[0].lstrip("/")
        # OpenWrt may express the loader as an absolute symlink to its own libc.
        if loader.is_symlink() and os.readlink(loader)=="/lib/libc.so":
            loader.unlink();loader.symlink_to("libc.so")
        resolved=loader.resolve(strict=True)
        if not resolved.is_relative_to(guest.resolve()) or not resolved.is_file():
            raise ValueError("loader outside guest root")
        receipt["loaderSha256"]=sha(resolved.read_bytes())
    # No extra code or libraries pulled from other versions.
    return guest

def peer(role,log):
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        s.bind((PEERS[role],PORT));s.listen(4)
        print("READY",flush=True)
        while True:
            c,addr=s.accept()
            with c:
                c.settimeout(3)
                buf=b""
                while len(buf)<64:
                    part=c.recv(64-len(buf))
                    if not part:break
                    buf+=part
                    if buf.endswith(b"\n"):break
                if addr[0]!="192.0.2.3" or not re.fullmatch(rb"(baseline|recovery)-[ab]\n",buf):
                    continue
                reply=b"echo:"+role.encode()+b":"+buf
                with open(log,"a",encoding="ascii") as f:
                    f.write(buf.decode("ascii"));f.flush();os.fsync(f.fileno())
                c.sendall(reply)
                c.shutdown(socket.SHUT_WR)

def lab(guest,root,uid,gid):
    ns={r:"hfl"+r for r in ("s","a","b","w")}
    procs={};checks={};rows=[]
    def ip(*a):return run("ip",*a,text=True).stdout.strip()
    def priv(role,*args):
        return ["ip","netns","exec",ns[role],"setpriv","--reuid",uid,"--regid",gid,
                "--clear-groups","--no-new-privs","--bounding-set=-all","--inh-caps=-all",
                "--ambient-caps=-all",*args]
    def guest_call(*args,inp=b"",deadline=6):
        cmd=priv("w","/usr/bin/qemu-arm","-L",str(guest),str(guest/"bin/busybox"),*args)
        try:
            p=subprocess.run(cmd,input=inp,capture_output=True,timeout=deadline)
            return p.returncode,p.stdout,p.stderr
        except subprocess.TimeoutExpired as e:
            return "TIMEOUT",e.stdout or b"",e.stderr or b""
    def observed(role):
        path=root/(role+".events")
        return path.read_text().splitlines() if path.exists() else []
    created=[]
    try:
        # The switch and all interfaces live in disposable namespaces, not the host LAN.
        for r in ns:
            ip("netns","add",ns[r]);created.append(ns[r])
        ip("-n",ns["s"],"link","add","br0","type","bridge")
        ip("-n",ns["s"],"link","set","br0","up")
        for i,r in enumerate(("a","b","w"),1):
            host="hflh"+r;dev="hfld"+r
            ip("link","add",host,"type","veth","peer","name",dev)
            ip("link","set",host,"netns",ns["s"])
            ip("link","set",dev,"netns",ns[r])
            ip("-n",ns["s"],"link","set",host,"master","br0")
            ip("-n",ns["s"],"link","set",host,"up")
            ip("-n",ns[r],"link","set",dev,"name","eth0")
            ip("-n",ns[r],"addr","add","192.0.2."+str(i)+"/24","dev","eth0")
            ip("-n",ns[r],"link","set","eth0","up")
            ip("-n",ns[r],"link","set","lo","up")
        for r in ns:
            checks[r+"NoIPv4Default"]=ip("-n",ns[r],"route","show","default")==""
            checks[r+"NoIPv6Default"]=ip("-n",ns[r],"-6","route","show","default")==""
        checks["exactThreeSwitchPorts"]=len(ip("-n",ns["s"],"-o","link","show","master","br0").splitlines())==3
        # OpenWrt's BusyBox configuration does not necessarily implement --list.
        # Probe the exact applet directly; a usage response is sufficient here.
        code,output,err=guest_call("nc","--help")
        help_text=(output+err).decode(errors="replace")
        checks["armBusyboxExecuted"]=code in (0,1) and "applet not found" not in help_text.lower() and bool(re.search(r"(?im)usage:\s+(?:busybox\s+)?nc\b",help_text))
        print("ARM_APPLET_PROBE",code,help_text[:400].replace("\n"," | "),flush=True)
        if not checks["armBusyboxExecuted"]:
            return dict(checks=checks,phases=rows)
        for role in PEERS:
            p=subprocess.Popen(priv(role,sys.executable,SCRIPT,"peer",role,str(root/(role+".events"))),
                               stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            procs[role]=p
            if not select.select([p.stdout],[],[],5)[0] or p.stdout.readline().strip()!="READY":
                raise RuntimeError("peer readiness")
        checks["independentPeerProcesses"]=procs["a"].pid!=procs["b"].pid
        for stage in ("baseline","partition","recovery"):
            desired="down" if stage=="partition" else "up"
            ip("-n",ns["s"],"link","set","hflhw",desired)
            for role,address in PEERS.items():
                token=(stage+"-"+role+"\n").encode()
                before=observed(role)
                start=time.monotonic()
                code,out,err=guest_call("nc",address,str(PORT),inp=token,deadline=5)
                elapsed=round((time.monotonic()-start)*1000)
                after=observed(role)
                if stage=="partition":
                    checks[stage+role+"NoEcho"]=not out and code!=0
                    checks[stage+role+"NoPeerEffect"]=before==after
                else:
                    checks[stage+role+"Echo"]=code==0 and out==b"echo:"+role.encode()+b":"+token
                    checks[stage+role+"PeerEffect"]=after==before+[token.decode().strip()]
                rows.append(dict(stage=stage,peer=role,code=code,elapsedMs=elapsed))
                print("ARM_PEER",stage,role,code,elapsed,
                      "reply",len(out),"peerRecords",len(after),flush=True)
                if stage!="partition" and not checks[stage+role+"Echo"]:
                    print("ARM_NC_DIAGNOSTIC",err.decode(errors="replace")[-300:],repr(out[:100]))
        for role in PEERS:
            checks[role+"ExactPeerLedger"]=observed(role)==["baseline-"+role,"recovery-"+role]
    finally:
        for p in procs.values():
            p.terminate()
            try:p.communicate(timeout=3)
            except subprocess.TimeoutExpired:p.kill();p.communicate(timeout=3)
        for n in reversed(created):
            subprocess.run(["ip","netns","del",n],capture_output=True,timeout=10)
        for r in ("a","b","w"):
            subprocess.run(["ip","link","del","hflh"+r],capture_output=True,timeout=5)
    print("HETEROGENEOUS_CHECKS",sum(checks.values()),len(checks),json.dumps(checks,sort_keys=True))
    return dict(checks=checks,phases=rows)

def main(out):
    result=dict(schema="public.heterogeneous-arm-userspace/v1",release=RELEASE,
                exactTarget="linksys_wrt3200acm",qemuUserMode=True,
                wholeDevice=False,radioFirmware=False,nativeMesh=False,
                creProductAdapter=False,physicalInterop=False)
    try:
        with tempfile.TemporaryDirectory(prefix="heterogeneous-arm-") as d:
            root=pathlib.Path(d)
            guest=acquire(root,result)
            result["qemuVersion"]=run("qemu-arm","--version",text=True).stdout.splitlines()[0]
            p=run("sudo",sys.executable,SCRIPT,"lab",str(guest),str(root),
                  str(os.getuid()),str(os.getgid()),timeout=100,text=True)
            lines=p.stdout.splitlines()
            for line in lines:print(line)
            reports=[l[len("LAB_REPORT "):] for l in lines if l.startswith("LAB_REPORT ")]
            if len(reports)!=1:raise RuntimeError("lab receipt missing")
            result.update(json.loads(reports[0]))
    except subprocess.CalledProcessError as e:
        print("HETEROGENEOUS_FAILED",str(e.stdout)[-2000:],str(e.stderr)[-1000:])
        result["error"]=type(e).__name__
    except Exception as e:
        print("HETEROGENEOUS_BLOCKED",type(e).__name__,str(e)[:250])
        result["error"]=type(e).__name__
    checks=result.get("checks",{})
    result["passedChecks"]=sum(checks.values())
    result["executedChecks"]=len(checks)
    result["qualification"]="PASS" if len(checks)==25 and all(checks.values()) else "NOT_QUALIFIED"
    out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("HETEROGENEOUS_ARM",result["qualification"],result["passedChecks"],result["executedChecks"])
    return 0 if result["qualification"]=="PASS" else 2

if __name__=="__main__":
    if sys.argv[1]=="peer":peer(*sys.argv[2:])
    elif sys.argv[1]=="lab":
        print("LAB_REPORT",json.dumps(lab(pathlib.Path(sys.argv[2]),pathlib.Path(sys.argv[3]),*sys.argv[4:])))
    else:raise SystemExit(main(pathlib.Path(sys.argv[1])))
