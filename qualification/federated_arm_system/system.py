#!/usr/bin/env python3
"""Public pinned ARM system boot and exact WRT-target userspace on generic ARM."""
import hashlib, json, os, pathlib, re, select, stat, subprocess, sys, tempfile, time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"federated_heterogeneous"))
from lab import acquire, get, sha, RELEASE, run
BASE="https://downloads.openwrt.org/releases/25.12.5/targets/armsr/armv7/"
PINS={"generic-initramfs-kernel.bin":"25a94f7622b70f059a7ac79d3d9ac09dac64e86b838d4e83395e385919632859",
      "generic-kernel.bin":"0dadb3ce2b41787f44094490175496f64c875b45b603e3f53463d74141c08356"}
HERE=pathlib.Path(__file__).resolve().parent

def kernels(root,report):
    manifest=get(BASE+"sha256sums",500_000)
    rows=[line.split() for line in manifest.decode().splitlines()]
    result={}
    for suffix,pin in PINS.items():
        name="openwrt-"+RELEASE+"-armsr-armv7-"+suffix
        found=[r[0] for r in rows if len(r)==2 and r[1].lstrip("*./")==name]
        if found!=[pin]:raise ValueError("kernel manifest pin mismatch")
        b=get(BASE+name,20_000_000)
        if sha(b)!=pin:raise ValueError("kernel byte pin mismatch")
        path=root/suffix;path.write_bytes(b);result[suffix]=path
    report["kernelPins"]=PINS;report["kernelChecksumListSha256"]=sha(manifest)
    return result

class Serial:
    def __init__(self,kernel,extra=()):
        args=["qemu-system-arm","-no-user-config","-nodefaults","-M","virt,accel=tcg",
              "-cpu","cortex-a15","-m","256","-smp","1","-display","none","-monitor","none",
              "-serial","stdio","-nic","none","-no-reboot","-kernel",str(kernel),*extra]
        self.p=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        self.data=bytearray()
    def read(self,timeout=.25):
        if select.select([self.p.stdout],[],[],timeout)[0]:
            data=os.read(self.p.stdout.fileno(),65536);self.data.extend(data)
            if len(self.data)>2_000_000:raise ValueError("serial budget")
            return bool(data)
        return True
    def text(self):return self.data.decode(errors="replace").replace("\r","")
    def until(self,regex,timeout=60):
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            m=re.search(regex,self.text(),re.M)
            if m:return m
            if not self.read() and self.p.poll() is not None:break
        raise RuntimeError("missing serial marker")
    def send(self,s):
        self.p.stdin.write(s.encode());self.p.stdin.flush()
    def retire(self,timeout=20):
        end=time.monotonic()+timeout
        while self.p.poll() is None and time.monotonic()<end:self.read()
        if self.p.poll() is None:return False
        while self.read(0):
            if not select.select([self.p.stdout],[],[],0)[0]:break
        return self.p.returncode==0
    def close(self):
        if self.p.poll() is None:self.p.kill();self.p.wait(timeout=5)
        self.p.stdin.close();self.p.stdout.close()

def stock(kernel,checks):
    s=Serial(kernel,["-append","console=ttyAMA0"])
    try:
        s.until(r"(Please press Enter to activate this console|root@[^:\n]+:[^\n]*#)",75)
        s.send("\n");s.until(r"root@[^:\n]+:[^\n]*#",15)
        checks["stockSerialShell"]=True
        # Quoted format makes serial command echo distinct from emitted marker lines.
        s.send("printf '\\n%s\\n' STOCK_BEGIN; uname -m; ubus -t 5 call system board; "
               "printf '\\n%s\\n' BOARD_END; uci -q get 'system.@system[0].hostname'; "
               "printf '\\n%s\\n' UCI_END; cat /proc/net/route; "
               "printf '\\n%s\\n' ROUTE_END; ls /sys/class/net; printf '\\n%s\\n' STOCK_END\n")
        s.until(r"^STOCK_END$",25)
        text=s.text().split("\nSTOCK_BEGIN\n",1)[1].split("\nSTOCK_END",1)[0]
        board,rest=text.split("\nBOARD_END\n",1)
        host,rest=rest.split("\nUCI_END\n",1)
        route,interfaces=rest.split("\nROUTE_END\n",1)
        checks["stockArmMachine"]=board.splitlines()[0].strip()=="armv7l"
        a=board.find("{");b=board.rfind("}")
        obj=json.loads(board[a:b+1]);release=obj.get("release",{})
        checks["stockUbusBoardRelease"]=release.get("version")==RELEASE and release.get("target")=="armsr/armv7"
        checks["stockUciRead"]=host.strip()=="OpenWrt"
        checks["stockNoDefaultRoute"]=route.splitlines()[0].startswith("Iface") and not any(
            len(line.split())>=8 and line.split()[1]=="00000000" and line.split()[7]=="00000000"
            for line in route.splitlines()[1:])
        checks["stockOnlyLoopback"]=interfaces.split()==["lo"]
        print("ARM_STOCK_OBSERVED",obj.get("kernel"),release.get("version"),release.get("target"),host.strip(),flush=True)
        s.send("poweroff -f\n");checks["stockCleanRetirement"]=s.retire()
    except Exception as e:
        print("ARM_STOCK_BLOCKED",type(e).__name__,str(e)[:200],s.text()[-1600:],flush=True)
    finally:s.close()

def cpio(root,guest,exe):
    # Build bounded newc without extracting arbitrary paths or host device access.
    data=bytearray()
    def record(name,mode,content=b"",rmajor=0,rminor=0):
        nameb=name.encode()+b"\0"
        fields=(0,mode,0,0,1,0,len(content),0,0,rmajor,rminor,len(nameb),0)
        data.extend(b"070701"+b"".join(("%08x"%x).encode() for x in fields));data.extend(nameb)
        data.extend(b"\0"*((-len(data))%4));data.extend(content);data.extend(b"\0"*((-len(data))%4))
    for name in ("bin","lib","proc","sys","dev","tmp"):record(name,stat.S_IFDIR|0o755)
    record("dev/console",stat.S_IFCHR|0o600,rmajor=5,rminor=1)
    record("dev/null",stat.S_IFCHR|0o666,rmajor=1,rminor=3)
    record("init",stat.S_IFREG|0o755,exe.read_bytes())
    record("bin/busybox",stat.S_IFREG|0o755,(guest/"bin/busybox").read_bytes())
    for name in ("ld-musl-armhf.so.1","libc.so","libgcc_s.so.1"):
        p=guest/"lib"/name
        if p.is_symlink():
            target=os.readlink(p)
            if target not in ("libc.so","/lib/libc.so"):raise ValueError("unexpected loader link")
            record("lib/"+name,stat.S_IFLNK|0o777,b"libc.so")
        elif p.is_file():record("lib/"+name,stat.S_IFREG|0o755,p.read_bytes())
    record("TRAILER!!!",0)
    path=root/"wrt-initramfs.cpio";path.write_bytes(data);return path

def hybrid(kernel,root,checks,report):
    guest=acquire(root,report)
    exe=root/"init-arm"
    run("arm-linux-gnueabihf-gcc","-static","-O2","-Wall","-Wextra","-Werror",str(HERE/"init.c"),"-o",str(exe),timeout=30)
    report["syntheticInitSha256"]=sha(exe.read_bytes())
    ram=cpio(root,guest,exe);report["derivedInitramfsSha256"]=sha(ram.read_bytes())
    s=Serial(kernel,["-initrd",str(ram),"-append","console=ttyAMA0 rdinit=/init panic=1"])
    try:
        s.until(r"^ARM_RETIRE$",65)
        txt=s.text()
        checks["hybridArmMachine"]=bool(re.search(r"^ARM_NATIVE machine=armv7l kernel=",txt,re.M))
        checks["hybridProcSysMounted"]="ARM_MOUNTS proc=0 sys=0" in txt
        checks["hybridLoopback"]="ARM_LOOPBACK up=0" in txt
        checks["hybridExactTargetHelp"]="Usage: nc" in txt and "ARM_TARGET_HELP exit=0" in txt
        checks["hybridClosedPortRefused"]=bool(re.search(r"^ARM_TARGET_CLOSED_PORT exit=1$",txt,re.M))
        checks["hybridCleanRetirement"]=s.retire()
        print("ARM_HYBRID_OBSERVED", "\n".join(l for l in txt.splitlines() if l.startswith("ARM_")),flush=True)
    except Exception as e:
        print("ARM_HYBRID_BLOCKED",type(e).__name__,str(e)[:200],s.text()[-1600:],flush=True)
    finally:s.close()

def main(out):
    checks={};report=dict(schema="public.arm-system-rehost/v1",release=RELEASE,
        genericOpenWrtTarget="armsr/armv7",targetUserspace="linksys_wrt3200acm",
        actualWrtBoard=False,radioFirmware=False,nativeMesh=False,creProductAdapter=False,
        physicalInterop=False,networkUplink=False)
    try:
        with tempfile.TemporaryDirectory(prefix="arm-system-") as d:
            root=pathlib.Path(d);ks=kernels(root,report)
            stock(ks["generic-initramfs-kernel.bin"],checks)
            hybrid(ks["generic-kernel.bin"],root,checks,report)
    except Exception as e:print("ARM_SYSTEM_BLOCKED",type(e).__name__,str(e)[:250],flush=True);report["error"]=type(e).__name__
    report.update(checks=checks,passedChecks=sum(checks.values()),executedChecks=len(checks))
    report["qualification"]="PASS" if len(checks)==13 and all(checks.values()) else "NOT_QUALIFIED"
    out.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("ARM_SYSTEM",report["qualification"],report["passedChecks"],report["executedChecks"],json.dumps(checks,sort_keys=True))
    return 0 if report["qualification"]=="PASS" else 2
if __name__=="__main__":raise SystemExit(main(pathlib.Path(sys.argv[1])))
