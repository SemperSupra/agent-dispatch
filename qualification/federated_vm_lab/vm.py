#!/usr/bin/env python3
"""Two actual QEMU system guests over a private Unix socketpair Ethernet link.
Synthetic Linux guests, not native AVM firmware or CRE product integration."""
import hashlib, json, os, pathlib, socket, subprocess, sys, tempfile, time
from capture import read_capture, correlate

def sha(path):
    d=hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):d.update(b)
    return d.hexdigest()

def experiment(root, build):
    a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
    procs=[]; errors=[]; codes=[]
    try:
        for role,sock,mac in (("a",a,"02:00:00:00:00:01"),("b",b,"02:00:00:00:00:02")):
            log=root/(role+".qemu")
            err=log.open("wb");errors.append(err)
            args=["qemu-system-x86_64","-no-user-config","-nodefaults","-machine","q35,accel=tcg",
                "-m","512","-smp","1","-display","none","-monitor","none","-no-reboot",
                "-kernel",str(build/"kernel"),"-initrd",str(build/"initramfs.gz"),
                "-append","console=ttyS0 rdinit=/init quiet panic=1 net.ifnames=0 ipv6.disable=1 labrole="+role,
                "-serial","file:"+str(root/(role+".serial")),
                "-netdev","socket,id=link,fd="+str(sock.fileno()),
                "-device","virtio-net-pci,netdev=link,mac="+mac,
                "-object","filter-dump,id=cap,netdev=link,file="+str(root/(role+".pcap"))]
            procs.append(subprocess.Popen(args,pass_fds=(sock.fileno(),),stdout=err,stderr=err))
        distinct=procs[0].pid!=procs[1].pid
        a.close();b.close()
        deadline=time.monotonic()+120
        for p in procs:
            try: codes.append(p.wait(timeout=max(1,deadline-time.monotonic())))
            except subprocess.TimeoutExpired: codes.append("TIMEOUT");p.kill();p.wait(timeout=5)
    finally:
        a.close();b.close()
        for p in procs:
            if p.poll() is None:p.kill();p.wait(timeout=5)
        for e in errors:e.close()
    checks={"distinctQemuProcesses":distinct,"bothExitedZero":codes==[0,0]}
    for role,own,peer,mac in [("a","192.0.2.1","192.0.2.2","02:00:00:00:00:01"),("b","192.0.2.2","192.0.2.1","02:00:00:00:00:02")]:
        p=root/(role+".serial");log=p.read_text(errors="replace") if p.exists() else ""
        checks[role+"Ready"]="GUEST_READY role="+role+" ip="+own+" mac="+mac+" default_route=none" in log
        checks[role+"Ping"]="GUEST_PING_PASS role="+role+" peer="+peer in log
        checks[role+"RouteGuard"]="GUEST_ROUTE_GUARD_PASS role="+role in log
        for line in log.splitlines():
            if line.startswith("LEGACY_ROUTE_QUERY") or line.startswith("eth0") or line.startswith("GUEST_ROUTE_GUARD_PASS"):
                print("GUEST_ROUTE_EVIDENCE",line)
        checks[role+"Shutdown"]="GUEST_SHUTDOWN role="+role in log
        checks[role+"NoFailure"]="GUEST_FAIL" not in log
        if not checks[role+"Ready"] or not checks[role+"Ping"]:
            print("GUEST_DIAGNOSTIC",role,log[-1000:].replace("\x00",""))
            q=root/(role+".qemu");print("QEMU_DIAGNOSTIC",role,q.read_text(errors="replace")[-1000:])
    captures={}
    for role in ("a","b"):
        try:
            captures[role]=read_capture(root/(role+".pcap"))
            checks[role+"CaptureValid"]=True
        except (OSError,ValueError) as e:
            print("CAPTURE_ERROR",role,type(e).__name__)
            captures[role]=set()
            checks[role+"CaptureValid"]=False
    checks.update(correlate(captures))
    print("VM_REPETITION",sum(checks.values()),len(checks),json.dumps(checks,sort_keys=True))
    return checks

def main():
    build=pathlib.Path(sys.argv[1]).resolve();out=pathlib.Path(sys.argv[2])
    checks=[];error=None
    try:
        for i in range(2):
            with tempfile.TemporaryDirectory(prefix="qemu-federation-") as d:checks.append(experiment(pathlib.Path(d),build))
    except Exception as e:
        error=type(e).__name__;print("VM_BLOCKED",error)
    stable=len(checks)==2 and checks[0]==checks[1]
    result=dict(schema="public.two-vm-federation/v2",kernelVersion=(build/"kernel-version").read_text().strip(),
        kernelSha256=sha(build/"kernel"),initramfsSha256=sha(build/"initramfs.gz"),
        qemuVersion=subprocess.check_output(["qemu-system-x86_64","--version"],text=True).splitlines()[0],
        repetitions=checks,repeatable=stable,error=error,
        passedChecks=sum(sum(r.values()) for r in checks),executedChecks=sum(len(r) for r in checks),
        isolatedTransport="AF_UNIX socketpair QEMU socket netdev; no external uplink",
        captureRule="both endpoint captures; matched echo id/sequence/payload; no global-clock claim",
        originalVendorFirmware=False,creProductAdapter=False,physicalInterop=False)
    result["qualification"]="PASS" if stable and result["passedChecks"]==result["executedChecks"]==40 else "NOT_QUALIFIED"
    out.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print("QEMU_FEDERATION",result["qualification"],result["passedChecks"],result["executedChecks"],"repeatable",stable,"kernel",result["kernelVersion"],"qemu",result["qemuVersion"])
    return 0 if result["qualification"]=="PASS" else 2
if __name__=="__main__":raise SystemExit(main())
