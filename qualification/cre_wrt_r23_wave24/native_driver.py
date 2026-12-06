#!/usr/bin/env python3
"""Native Linux module registration of exact upstream mwlwifi in an isolated VM.
No matching radio device is present. This is a generic x86_64 kernel donor,
not the target ARM OpenWrt kernel, firmware loading, PCIe command execution,
or a claim about radio hardware. No vendor executable artifact is uploaded.
"""
import gzip
import hashlib
import json
import lzma
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

OUT=Path("out-native-driver")
PIN="db97edf20fadea2617805006f5230665fadc6a8c"
SRC=Path("upstream-mwlwifi").resolve()

def require(ok,msg):
    if not ok: raise ValueError(msg)

def sha(b):return hashlib.sha256(b).hexdigest()

def cmd(args,timeout=60,cwd=None):
    p=subprocess.run(args,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
    if p.returncode:
        raise RuntimeError(str(args[0])+" exit "+str(p.returncode)+": "+p.stdout[-2200:].decode(errors="replace"))
    return p.stdout

def source_blob(path,expected):
    b=(SRC/path).read_bytes()
    require(hashlib.sha1(("blob "+str(len(b))+"\0").encode()+b).hexdigest()==expected,"source blob "+path)
    return sha(b)

def kernel_version():
    candidates=[]
    for p in Path("/usr/src").glob("linux-headers-*-generic"):
        if (p/"Makefile").exists():
            candidates.append(p.name.removeprefix("linux-headers-"))
    require(candidates,"generic kernel headers absent")
    return cmd(["sort","-V"],timeout=5).decode() if False else max(candidates,key=lambda x:tuple(int(y) for y in re.findall(r"\d+",x)))

def make_newc(path,entries):
    """Minimal newc archive; create guest console without host mknod."""
    with path.open("wb") as f:
        def add(name,mode,data=b"",rmaj=0,rmin=0):
            n=name.encode()+b"\0"
            header=b"070701"+b"".join(("%08x"%v).encode() for v in
                (0,mode,0,0,1,0,len(data),0,0,rmaj,rmin,len(n),0))
            f.write(header+n);f.write(b"\0"*((-f.tell())%4))
            f.write(data);f.write(b"\0"*((-f.tell())%4))
        for name,mode,data,maj,minor in entries:add(name,mode,data,maj,minor)
        add("TRAILER!!!",0)
        f.write(b"\0"*((-f.tell())%512))

def module_bytes(p):
    b=p.read_bytes()
    if p.suffix==".zst":b=cmd(["zstd","-q","-d","-c",str(p)],30)
    elif p.suffix==".xz":b=lzma.decompress(b)
    elif p.suffix==".gz":b=gzip.decompress(b)
    require(b[:4]==b"\x7fELF" and len(b)<=16_000_000,"guest module shape")
    return b

def main():
    report={"schema":"rdte.w8964.native-linux-module-registration/1","verdict":"NOT_RUN",
        "claim_ceiling":"UPSTREAM_NATIVE_GENERIC_LINUX_MODULE_REGISTRATION_WITHOUT_DEVICE",
        "target_arm_kernel":False,"actual_radio_bound":False,"actual_pcie_command":False,
        "firmware_executed":False,"physical_access":False,"full_cre":False,"f3_accepted":False}
    try:
        require(cmd(["git","-C",str(SRC),"rev-parse","HEAD"],10).decode().strip()==PIN,"upstream revision")
        report["source_sha256"]={p:source_blob(p,s) for p,s in {
            "Makefile":"6c5b4968e097e44c0ab14e4355c5d9f655d45f88",
            "hif/pcie/pcie.c":"81dbfe53857cd78d11abeac194834568ebb2a214",
            "hif/pcie/dev.h":"f7173e077e6535c2b2c503cc8ad2df462ca3d321"}.items()}
        report["source_commit"]=PIN
        kver=kernel_version();report["guest_kernel_release"]=kver
        kdir=Path("/usr/src")/("linux-headers-"+kver)
        report["stage"]="native_module_build"
        log=cmd(["make","-C",str(kdir),"M="+str(SRC),"-j2","modules"],240)
        mod=SRC/"mwlwifi.ko";require(mod.is_file(),"native module missing")
        raw=mod.read_bytes()
        require(raw[:6]==b"\x7fELF\x02\x01" and int.from_bytes(raw[18:20],"little")==62,"module not x86_64 ELF")
        vermagic=cmd(["modinfo","-F","vermagic",str(mod)],15).decode().strip()
        require(vermagic.split()[0]==kver,"vermagic mismatch")
        aliases=cmd(["modinfo","-F","alias",str(mod)],15).decode().splitlines()
        require(any("v000011ABd00002B40" in a.upper().replace("V","v").replace("D","d") for a in aliases)
                or any("V000011ABD00002B40" in a.upper() for a in aliases),"target PCI identity absent")
        deps=[s for s in cmd(["modinfo","-F","depends",str(mod)],15).decode().strip().split(",") if s]
        require(all(re.fullmatch(r"[A-Za-z0-9_-]+",d) for d in deps),"dependency name")
        report["native_module"]={"sha256":sha(raw),"bytes":len(raw),"vermagic":vermagic,
            "aliases":aliases,"dependencies":deps,"build_log_sha256":sha(log)}
        report["stage"]="guest_kernel_materialization"
        with tempfile.TemporaryDirectory() as td:
            td=Path(td);pkg=td/"packages";pkg.mkdir();root=td/"kernel";root.mkdir()
            # Download and unpack, never install or boot a kernel on the runner host.
            names=["linux-image-"+kver,"linux-modules-"+kver]
            if deps:names.append("linux-modules-extra-"+kver)
            cmd(["apt-get","-o","Acquire::Retries=1","download",*names],180,cwd=pkg)
            packages=sorted(pkg.glob("*.deb"));require(len(packages)==len(names),"kernel package set")
            report["kernel_packages"]=[{"name":p.name,"sha256":sha(p.read_bytes()),"bytes":p.stat().st_size} for p in packages]
            for p in packages:cmd(["dpkg-deb","-x",str(p),str(root)],90)
            kernel=root/"boot"/("vmlinuz-"+kver);require(kernel.is_file(),"guest kernel absent")
            report["guest_kernel_sha256"]=sha(kernel.read_bytes())
            cmd(["depmod","-b",str(root),kver],60)
            ordered=[]
            for dep in deps:
                lines=cmd(["modprobe","-d",str(root),"-S",kver,"--show-depends",dep],20).decode().splitlines()
                for line in lines:
                    if line.startswith("builtin "):continue
                    require(line.startswith("insmod "),"unsupported dependency directive")
                    p=Path(line.split()[1])
                    if not p.is_absolute():p=root/p
                    if not p.is_relative_to(root):p=root/str(p).lstrip("/")
                    require(p.is_file() and p.resolve().is_relative_to(root),"dependency outside guest tree")
                    if p not in ordered:ordered.append(p)
            require(len(ordered)<=48,"dependency budget")
            modules=[(f"modules/{i:02d}.ko",module_bytes(p)) for i,p in enumerate(ordered)]
            report["guest_dependency_modules"]=[{"file":p.name,"sha256":sha(b),"bytes":len(b)} for p,(_,b) in zip(ordered,modules)]
            init_lines=["#!/bin/busybox sh","set -eu","B=/bin/busybox",
              'fail() { echo "RDTE_GUEST_FAILED:$1"; $B poweroff -f; exit 1; }',
              "$B mount -t proc proc /proc","$B mount -t sysfs sysfs /sys","$B mount -t devtmpfs devtmpfs /dev",
              'echo "RDTE_GUEST_KERNEL:$($B uname -r)"',
              '[ "$($B uname -r)" = "'+kver+'" ] || fail kernel',
              '[ ! -e /sys/module/mwlwifi ] || fail already_loaded']
            init_lines.extend("$B insmod /"+n+" || fail dep_"+str(i) for i,(n,_) in enumerate(modules))
            init_lines.extend(["$B insmod /modules/mwlwifi.ko || fail module",
              "[ -d /sys/module/mwlwifi ] || fail sys_module",
              "[ -d /sys/bus/pci/drivers/mwlwifi ] || fail registration",
              'for x in /sys/bus/pci/drivers/mwlwifi/*:*; do [ ! -e "$x" ] || fail unexpected_binding; done',
              'echo "RDTE_NATIVE_REGISTERED_UNBOUND"',
              "$B rmmod mwlwifi || fail unload",
              "[ ! -e /sys/module/mwlwifi ] || fail lingering_module",
              "[ ! -e /sys/bus/pci/drivers/mwlwifi ] || fail lingering_driver",
              'echo "RDTE_NATIVE_REGISTER_UNREGISTER_PASS"'," $B poweroff -f"])
            busy=Path(shutil.which("busybox") or "/bin/busybox").read_bytes()
            entries=[(d,stat.S_IFDIR|0o755,b"",0,0) for d in ("bin","dev","proc","sys","modules")]
            entries += [("dev/console",stat.S_IFCHR|0o600,b"",5,1),("dev/null",stat.S_IFCHR|0o666,b"",1,3),
              ("bin/busybox",stat.S_IFREG|0o755,busy,0,0),
              ("init",stat.S_IFREG|0o755,("\n".join(init_lines)+"\n").encode(),0,0)]
            entries.extend((n,stat.S_IFREG|0o644,b,0,0) for n,b in modules+[("modules/mwlwifi.ko",raw)])
            initrd=td/"guest.cpio";make_newc(initrd,entries)
            report["initramfs_sha256"]=sha(initrd.read_bytes())
            report["qemu_version"]=cmd(["qemu-system-x86_64","--version"],10).decode().splitlines()[0]
            report["stage"]="isolated_native_guest"
            guest=cmd(["qemu-system-x86_64","-machine","q35,accel=tcg","-cpu","max","-m","768","-smp","2",
               "-nodefaults","-display","none","-monitor","none","-serial","stdio","-nic","none","-no-reboot",
               "-kernel",str(kernel),"-initrd",str(initrd),
               "-append","console=ttyS0 rdinit=/init panic=1 oops=panic loglevel=4"],180)
            t=guest.decode(errors="replace")
            report["guest_log_sha256"]=sha(guest)
            report["guest_observations"]=[line.strip() for line in t.splitlines() if line.startswith("RDTE_")]
            require("RDTE_GUEST_KERNEL:"+kver in t and "RDTE_NATIVE_REGISTERED_UNBOUND" in t and
                "RDTE_NATIVE_REGISTER_UNREGISTER_PASS" in t and "RDTE_GUEST_FAILED:" not in t,"native guest observation missing: "+t[-1000:])
        report["stage"]="complete"
        report["verdict"]="PASS_NATIVE_GENERIC_LINUX_MODULE_REGISTER_UNREGISTER"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:2400]}
    OUT.mkdir(exist_ok=True)
    (OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True))
    return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__":raise SystemExit(main())
