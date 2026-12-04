#!/usr/bin/env python3
"""Actual synthetic VM block state persistence, no host device or vendor writes."""
import hashlib,json,os,pathlib,re,subprocess,sys,tempfile,time
DISK=1024*1024
ROLES=("a","b")
def image(role=None,rev=0,value=0):
    b=bytearray(DISK)
    if role is not None:
        b[:8]=b"SYNST001";b[8:11]=bytes([ord(role),rev,value])
    return bytes(b)
def write(path,data):
    if len(data)!=DISK:raise ValueError("disk size")
    with path.open("xb") as f:
        f.write(data);f.flush();os.fsync(f.fileno())
def digest(data):return hashlib.sha256(data).hexdigest()
def controls(role,phase):
    if phase=="seed":return dict(initial="EMPTY",apply="APPLIED",duplicate="DUPLICATE",conflict="CONFLICT",stale="STALE",exact="MATCH")
    if phase=="resume":return dict(prior="MATCH",**({"advance":"APPLIED"} if role=="a" else {"replay":"DUPLICATE"}),exact="MATCH")
    if phase=="verify":return dict(persisted="MATCH")
    if phase=="reject":
        e="WRONG_ROLE" if role=="a" else "CORRUPT"
        return dict(admission=e,apply_denied=e,unchanged="MATCH")
    raise ValueError(phase)
def round_run(root,build,phase,disks,checks,boots):
    procs={};logs={}
    try:
        for role in ROLES:
            disk=disks[role]
            if disk.is_symlink() or not disk.is_file() or disk.stat().st_size!=DISK:
                raise ValueError("non-synthetic disk")
            log=root/(phase+"-"+role+".log")
            logs[role]=log
            with log.open("wb") as stream:
                p=subprocess.Popen(["qemu-system-x86_64","-no-user-config","-nodefaults",
                      "-machine","q35,accel=tcg","-m","256","-smp","1","-display","none","-monitor","none",
                      "-no-reboot","-nic","none","-kernel",str(build/"kernel"),
                      "-initrd",str(build/"initramfs.gz"),
                      "-append","console=ttyS0 rdinit=/init quiet panic=1 labrole="+role+" labphase="+phase,
                      "-serial","stdio","-drive","if=none,id=state,file="+str(disk)+",format=raw,cache=writeback",
                      "-device","virtio-blk-pci,drive=state,serial=state-"+role],
                      stdin=subprocess.DEVNULL,stdout=stream,stderr=subprocess.STDOUT)
            procs[role]=p
        checks[phase+"DistinctProcesses"]=procs["a"].pid!=procs["b"].pid
        until=time.monotonic()+70
        for role,p in procs.items():
            try:code=p.wait(timeout=max(1,until-time.monotonic()))
            except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5);code="TIMEOUT"
            log=logs[role].read_text(errors="replace")
            print("STATE_LOG",phase,role,code,log[-2200:],flush=True)
            pre=phase+role
            checks[pre+"Retirement"]=code==0 and "STATE_FAIL" not in log and "STATE_RETIRED role="+role+" phase="+phase in log
            ids=re.findall(r"STATE_BOOT role="+role+" phase="+phase+r" id=([0-9a-f-]{36})",log)
            checks[pre+"FreshBoot"]=len(ids)==1 and ids[0] not in boots
            boots.update(ids)
            expected=controls(role,phase)
            rows=re.findall(r"STATE_CONTROL role="+role+" phase="+phase+r" control=([a-z_]+) result=([A-Z_]+) expected=([A-Z_]+)",log)
            checks[pre+"ExactControls"]=len(rows)==len(expected) and all(expected.get(k)==a==b for k,a,b in rows) and len({k for k,_,_ in rows})==len(rows)
    finally:
        for p in procs.values():
            if p.poll() is None:p.kill();p.wait(timeout=5)
def main(out,build):
    result=dict(schema="public.synthetic-vm-state-persistence/v1",vendorFirmware=False,
                nativeMesh=False,creProductAdapter=False,physicalInterop=False,powerLossQualified=False)
    checks={};boots=set();hashes={}
    try:
        with tempfile.TemporaryDirectory(prefix="synthetic-state-") as d:
            root=pathlib.Path(d);disks={r:root/(r+".raw") for r in ROLES}
            for p in disks.values():write(p,image())
            checks["separateDiskInodes"]=disks["a"].stat().st_ino!=disks["b"].stat().st_ino
            checks["initialDisksEmpty"]=all(p.read_bytes()==image() for p in disks.values())
            for phase in ("seed","resume","verify"):
                round_run(root,build,phase,disks,checks,boots)
                for role,p in disks.items():
                    expected=image(role,2,1 if role=="a" else 2) if phase=="seed" else image(role,3,3) if role=="a" else image(role,2,2)
                    data=p.read_bytes()
                    checks[phase+role+"HostExactBytes"]=data==expected
                    hashes[phase+role]=digest(data)
            # Negative controls are fresh scratch copies, never the originals.
            wrong=disks["b"].read_bytes()
            corrupt=bytearray(wrong);corrupt[99]=1
            negative={"a":root/"wrong.raw","b":root/"corrupt.raw"}
            write(negative["a"],wrong);write(negative["b"],bytes(corrupt))
            round_run(root,build,"reject",negative,checks,boots)
            checks["wrongRoleDiskUnchanged"]=negative["a"].read_bytes()==wrong
            checks["corruptDiskUnchanged"]=negative["b"].read_bytes()==bytes(corrupt)
            checks["originalsUnchangedByNegatives"]=disks["a"].read_bytes()==image("a",3,3) and disks["b"].read_bytes()==image("b",2,2)
            checks["eightDistinctBoots"]=len(boots)==8
    except Exception as e:
        print("STATE_BLOCKED",type(e).__name__,str(e)[:250]);result["error"]=type(e).__name__
    result.update(checks=checks,hostDiskSha256=hashes,uniqueBoots=len(boots),
                  passedChecks=sum(checks.values()),executedChecks=len(checks))
    result["qualification"]="PASS" if len(checks)==40 and all(checks.values()) else "NOT_QUALIFIED"
    out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("STATE_PERSISTENCE",result["qualification"],result["passedChecks"],result["executedChecks"],"boots",len(boots),json.dumps(checks,sort_keys=True))
    return 0 if result["qualification"]=="PASS" else 2
if __name__=="__main__":raise SystemExit(main(pathlib.Path(sys.argv[1]),pathlib.Path(sys.argv[2])))
