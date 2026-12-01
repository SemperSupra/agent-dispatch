#!/usr/bin/env python3
"""Actual unmodified source-built TF-A T210 BL31 cold-entry experiment.
Only test firmware and original source-built diagnostics in isolated QEMU.
No stock NVIDIA TOS, physical hardware, flash, or release.
"""
import argparse,bisect,hashlib,json,os,pathlib,re,socket,subprocess,sys,time
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"cre_gpu_r07/bpmp_boot"))
from qmp_probe import qmp_command

def words(stream,addr,n):
    raw=qmp_command(stream,{"execute":"human-monitor-command","arguments":{"command-line":f"xp /{n}wx 0x{addr:x}"}})
    result=[]
    for line in raw.splitlines():
        if ":" in line: result.extend(int(v,16) for v in re.findall(r"0x([0-9a-fA-F]{1,8})\b",line.split(":",1)[1]))
    if len(result)!=n: raise RuntimeError(f"unavailable QMP memory view at {addr:x}")
    return result,raw

def run(a,mode,e):
    sock=a.tmp/f"{mode}.sock"
    bp=a.tmp/("bpmp-no-car.bin" if mode=="no_car" else "bpmp.bin")
    tr=a.tmp/("no-bl31.bin" if mode=="no_branch" else "trampoline.bin")
    uart=e/f"{mode}-uart.txt"
    cmd=[str(a.qemu),"-M","tegrax1","-m","2048","-audio","driver=none","-nodefaults","-display","none","-monitor","none","-serial",f"file:{uart}"]
    for path,addr in [(tr,0x80010000),(a.tmp/"bl33.bin",0x80020000),(a.tmp/"params.bin",0xff880000),(a.bl31,0xff800000)]:
        cmd+=["-device",f"loader,file={path},addr=0x{addr:x},force-raw=on"]
    cmd+=["-bootloader",str(bp),"-qmp",f"unix:{sock},server=on,wait=off"]
    samples=[]
    with (e/f"{mode}-stderr.txt").open("wb") as err:
        child=subprocess.Popen(cmd,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=err,start_new_session=True)
        try:
            until=time.monotonic()+12
            while not sock.exists() and child.poll() is None and time.monotonic()<until:time.sleep(.06)
            assert sock.exists(),f"QMP not available: {mode}"
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                conn.settimeout(4)
                conn.connect(str(sock));stream=conn.makefile("rwb",buffering=0)
                assert "QMP" in json.loads(stream.readline())
                qmp_command(stream,{"execute":"qmp_capabilities"})
                for interval in (.2,.6,1.4,3.0,5.0,8.0) if mode=="full" else (.2,.6,1.4,3.0):
                    time.sleep(interval)
                    w,raw=words(stream,0x8000a400,11)
                    regs=qmp_command(stream,{"execute":"human-monitor-command","arguments":{"command-line":"info registers"}})
                    pc=re.search(r"\bPC\s*=\s*(?:0x)?([0-9a-f]+)",regs,re.I)
                    samples.append({"interval_s":interval,"words":w,"raw":raw,"pc":int(pc.group(1),16) if pc else None,"registers":regs[:3000],"uart_bytes":uart.stat().st_size if uart.exists() else 0})
                stream.close()
        finally:
            if child.poll() is None:child.terminate()
            try:child.wait(timeout=4)
            except subprocess.TimeoutExpired:child.kill();child.wait(timeout=4)
    if sock.exists():sock.unlink()
    data=uart.read_bytes() if uart.exists() else b""
    return {"mode":mode,"samples":samples,"uart_bytes":len(data),"uart_sha256":hashlib.sha256(data).hexdigest(),"last_uart_lines":data.decode(errors="replace").splitlines()[-25:]}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--qemu",type=pathlib.Path,required=True)
    p.add_argument("--bl31",type=pathlib.Path,required=True)
    p.add_argument("--symbols",type=pathlib.Path,required=True)
    p.add_argument("--tmp",type=pathlib.Path,required=True)
    p.add_argument("--out",type=pathlib.Path,required=True)
    a=p.parse_args()
    a.out.mkdir(parents=True,exist_ok=True)
    assert hashlib.sha256(a.qemu.read_bytes()).hexdigest()=="41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
    assert hashlib.sha256(a.bl31.read_bytes()).hexdigest()=="8f1feefefddb8e1f88de83543141e2c5bba836d84a545afbf1046ed56bd262e3"
    symbols=sorted((int(x[0],16),x[2]) for line in a.symbols.read_text().splitlines() if len(x:=line.split())==3 and x[1] in ("t","T","w","W"))
    addrs=[x[0] for x in symbols]
    rows={}
    for mode in ("full","no_car","no_branch"):
        r=run(a,mode,a.out)
        for sample in r["samples"]:
            pc=sample["pc"]
            if pc is not None and 0xff800000<=pc<0xff840000 and addrs[0]<=pc<=addrs[-1]:
                i=bisect.bisect_right(addrs,pc)-1
                sample["nearest_bl31_text_symbol_unconfirmed"]={"symbol":symbols[i][1],"offset":pc-addrs[i]}
        last=r["samples"][-1]["words"]
        r.update({"trampoline_entered":any(x["words"][0]==0x54464131 for x in r["samples"]),"bl31_pc_observed":any(x["pc"] is not None and 0xff800000<=x["pc"]<0xff840000 for x in r["samples"]),"bl33_entered":last[2]==0x424c3333,"bl33_currentel":last[3] if last[2]==0x424c3333 else None,"bl33_arg0":last[4]|(last[5]<<32) if last[2]==0x424c3333 else None,"psci_query_returned":last[7]==0x53564331,"psci_result_raw":last[6] if last[7]==0x53564331 else None,"pmc_read_returned":last[10]==0x53564332,"pmc_status_raw":last[8] if last[10]==0x53564332 else None,"pmc_read_data":last[9] if last[10]==0x53564332 else None})
        rows[mode]=r
        print("SOURCE_TFA_NATIVE_PROFILE",mode,json.dumps({k:v for k,v in r.items() if k!="samples"},sort_keys=True))
    for mode in ("no_car","no_branch"):
        r=rows[mode]
        assert not r["bl31_pc_observed"] and not r["bl33_entered"] and not r["uart_bytes"]
    assert rows["full"]["trampoline_entered"] and rows["no_branch"]["trampoline_entered"] and not rows["no_car"]["trampoline_entered"]
    f=rows["full"]
    entered=f["bl31_pc_observed"] or f["bl33_entered"] or any("BL31:" in l or "BL3-1:" in l for l in f["last_uart_lines"])
    handoff=f["bl33_entered"] and f["bl33_currentel"]==8 and f["bl33_arg0"]==0x524335
    result={"schema":"cre.gpu.r35.source-tfa-native-cold-entry/1","profiles":rows,"actual_bl31_entry_observed":entered,"actual_bl33_handoff_qualified":handoff,"full_linux_boot":False,"physical_jetson_qualified":False,"stock_nvidia_tos":False,"driver_initialized":False}
    (a.out/"receipt.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print("SOURCE_TFA_NATIVE_COLD_ENTRY",json.dumps({k:v for k,v in result.items() if k!="profiles"},sort_keys=True))
    assert entered,"No independent evidence of actual BL31 execution"
if __name__=="__main__":main()
