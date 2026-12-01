#!/usr/bin/env python3
"""Real original GPL L4T 4.9 B01 kernel entry on source-qualified Tegra QEMU.

The source-built AArch64 Image and B01 DTB are loaded into the actual
T210 RAM by verified diagnostic QEMU loaders. Real BPMP ARMv7 code releases
A57, then original A64 EL3->EL2h entry passes the DTB in x0 and branches
to Image. QMP and real UART decide whether Linux *actually* ran.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"cre_gpu_r07"/"bpmp_boot"))
from qmp_probe import qmp_command

QEMU_SHA="41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
LINUX_SHA="65039e930c46ddef66b1b6d088a78ec89a08449af9fe66e5bcaa753453788ab4"
B01_DTB_SHA="6d6a343e6368859abcfc88b4fadcdaa54f45cc14dcf62a693c01c2c9456cfc2b"
LINUX_PA=0x80080000
DTB_PA=0x88000000
TRAMPOLINE_PA=0x80010000
BPMP_MARKER_PA=0x8000A200
EL3_MARKER_PA=0x8400A210
EL2_LEVEL_PA=0x8400A214
EL2_BRANCH_PA=0x8400A218
BPMP_VALUE=0xba5e0f00
EL3_VALUE=0xe3a0b001
EL2_BRANCH_VALUE=0xe2a0b002

def raw_sha(path):
    h=hashlib.sha256()
    with Path(path).open("rb") as f:
        for chunk in iter(lambda:f.read(1024*1024),b""):
            h.update(chunk)
    return h.hexdigest()

def validate_inputs(args):
    if raw_sha(args.binary)!=QEMU_SHA:
        raise ValueError("unapproved Tegra QEMU binary")
    if raw_sha(args.kernel)!=LINUX_SHA or raw_sha(args.dtb)!=B01_DTB_SHA:
        raise ValueError("unapproved original GPL L4T Image or B01 DTB bytes")
    with args.kernel.open("rb") as f:
        header=f.read(64)
    text_offset=struct.unpack_from("<Q",header,8)[0]
    image_size=struct.unpack_from("<Q",header,16)[0]
    if header[0x38:0x3c]!=b"ARM\x64" or text_offset!=0x80000 or image_size>0x4000000:
        raise ValueError("invalid original ARM64 Image header/placement")
    if args.kernel.stat().st_size>DTB_PA-LINUX_PA:
        raise ValueError("Image overlaps admitted DTB location")
    with args.dtb.open("rb") as f:
        blob=f.read()
    if blob[:4]!=bytes.fromhex("d00dfeed"):
        raise ValueError("source B01 FDT magic missing")
    if b"nvidia,p3449-0000-b00+p3448-0000-b00" not in blob:
        raise ValueError("wrong board compatible")
    if len(blob)>2*1024*1024:
        raise ValueError("DTB exceeds Linux boot protocol bound")
    for path in (args.bpmp,args.bpmp_no_car,args.trampoline,args.trampoline_no_branch):
        if not 8<=path.stat().st_size<=4096:
            raise ValueError("missing or over-limit diagnostic firmware code")
    return {"text_offset":text_offset,"image_size_header":image_size,"dtb_size":len(blob)}

def read_pa(stream,addr):
    line=qmp_command(stream,{"execute":"human-monitor-command",
                     "arguments":{"command-line":f"xp /1wx 0x{addr:x}"}})
    words=re.findall(r"0x([0-9a-fA-F]{1,8})\b",line)
    return {"word":int(words[-1],16) if words else None,"raw":line[:180]}

def run_case(args,mode,evidence):
    bpmp=args.bpmp_no_car if mode=="no_car" else args.bpmp
    tramp=args.trampoline_no_branch if mode=="no_branch" else args.trampoline
    sock=evidence/f"{mode}.sock"
    if sock.exists():sock.unlink()
    uart=evidence/f"{mode}-uart.txt"
    stderr=evidence/f"{mode}-stderr.txt"
    argv=[str(args.binary),"-M","tegrax1","-m",str(args.ram_mib),"-audio","driver=none",
          "-nodefaults","-display","none","-monitor","none",
          "-serial",f"file:{uart}",
          "-device",f"loader,file={args.kernel},addr=0x{LINUX_PA:x},force-raw=on",
          "-device",f"loader,file={args.dtb},addr=0x{DTB_PA:x},force-raw=on",
          "-device",f"loader,file={tramp},addr=0x{TRAMPOLINE_PA:x},force-raw=on",
          "-bootloader",str(bpmp),
          "-qmp",f"unix:{sock},server=on,wait=off"]
    samples=[]
    with stderr.open("wb") as error_file:
        child=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                               stderr=error_file,start_new_session=True)
        try:
            until=time.monotonic()+12
            while not sock.exists() and child.poll() is None and time.monotonic()<until:
                time.sleep(.06)
            if not sock.exists():
                raise RuntimeError(f"No source T210 QMP mode {mode}: exit={child.poll()}")
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                conn.settimeout(4)
                conn.connect(str(sock))
                stream=conn.makefile("rwb",buffering=0)
                greeting=json.loads(stream.readline())
                if "QMP" not in greeting:raise RuntimeError("no original QMP greeting")
                qmp_command(stream,{"execute":"qmp_capabilities"})
                for seconds in (.2,.6,1.4,3.0):
                    time.sleep(seconds)
                    observed={}
                    for key,pa in (("bpmp",BPMP_MARKER_PA),("el3",EL3_MARKER_PA),
                                   ("currentel",EL2_LEVEL_PA),("kernel_branch",EL2_BRANCH_PA),
                                   ("kernel_magic",LINUX_PA+0x38),("dtb_magic",DTB_PA)):
                        observed[key]=read_pa(stream,pa)
                    cpus=qmp_command(stream,{"execute":"query-cpus-fast"})
                    regs=qmp_command(stream,{"execute":"human-monitor-command",
                            "arguments":{"command-line":"info registers"}})
                    samples.append({"at_seconds":seconds,"physical_memory":observed,
                                    "cpu0":next((x for x in cpus if x.get("cpu-index")==0),{}),
                                    "cpu_count":len(cpus),"hmp_register_excerpt":regs[:3000]})
                status=qmp_command(stream,{"execute":"query-status"})
                stream.close()
        finally:
            if child.poll() is None:child.terminate()
            try:child.wait(timeout=4)
            except subprocess.TimeoutExpired:
                child.kill();child.wait(timeout=4)
    if sock.exists():sock.unlink()
    uart_text=uart.read_text(errors="replace")[-256*1024:] if uart.exists() else ""
    stderr_text=stderr.read_text(errors="replace")[-16*1024:]
    observed_linux=bool(re.search(r"\bLinux version 4\.9\.",uart_text))
    observed_nvgpu=bool(re.search(r"(?:gk20a|nvgpu|gm20b).*(?:init|probe|firmware)",uart_text,re.I))
    return {
     "mode":mode,"observations":samples,"qmp_status":status,
     "process_exit_after_bounded_shutdown":child.returncode,
     "source_built_kernel_header_loaded":any(x["physical_memory"]["kernel_magic"]["word"]==0x644d5241 for x in samples),
     "source_b01_dtb_loaded":any(x["physical_memory"]["dtb_magic"]["word"]==0xedfe0dd0 for x in samples),
     "bpmp_executed":any(x["physical_memory"]["bpmp"]["word"]==BPMP_VALUE for x in samples),
     "el3_entry_executed":any(x["physical_memory"]["el3"]["word"]==EL3_VALUE for x in samples),
     "el2_entry_executed":any(x["physical_memory"]["currentel"]["word"]==8 for x in samples),
     "kernel_branch_site_executed":any(x["physical_memory"]["kernel_branch"]["word"]==EL2_BRANCH_VALUE for x in samples),
     "actual_linux_version_4_9_uart_observed":observed_linux,
     "nvgpu_probe_or_firmware_uart_observed":observed_nvgpu,
     "uart_bytes":len(uart_text),"stderr_bytes":len(stderr_text),
     "physical_jetson_hil":False,"original_nvidia_firmware":False,
     "original_nvgpu_driver_initialized":False,
     "guest_rootfs":False,"device_performance_qualified":False
    }

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--binary",required=True,type=Path)
    parser.add_argument("--kernel",required=True,type=Path)
    parser.add_argument("--dtb",required=True,type=Path)
    parser.add_argument("--bpmp",required=True,type=Path)
    parser.add_argument("--bpmp-no-car",required=True,type=Path)
    parser.add_argument("--trampoline",required=True,type=Path)
    parser.add_argument("--trampoline-no-branch",required=True,type=Path)
    parser.add_argument("--out",required=True,type=Path)
    parser.add_argument("--ram-mib",required=False,type=int,choices=(1024,2048),default=1024,help="bounded QEMU RAM profile; original B01 DTB reports 2 GiB")
    a=parser.parse_args()
    admitted=validate_inputs(a)
    a.out.mkdir(parents=True,exist_ok=False)
    results=[]
    for mode in ("full","no_car","no_branch"):
        try:results.append(run_case(a,mode,a.out))
        except Exception as e:
            (a.out/f"{mode}-failure.txt").write_text(f"{type(e).__name__}: {e}\n")
            raise
    r={x["mode"]:x for x in results}
    classified=(r["full"]["source_built_kernel_header_loaded"] and
                r["full"]["source_b01_dtb_loaded"] and
                r["full"]["el3_entry_executed"] and r["full"]["el2_entry_executed"] and
                r["full"]["kernel_branch_site_executed"] and
                not r["no_car"]["el3_entry_executed"] and
                not r["no_car"]["kernel_branch_site_executed"] and
                r["no_branch"]["el2_entry_executed"] and
                r["no_branch"]["kernel_branch_site_executed"])
    out={
      "schema":"cre.gpu.r12.original-l4t49-native-entry/1",
      "kernel_source":"OE4T/linux-tegra-4.9@6944a5ce1dae5947ff24ada6b6592d9e3062d38c",
      "original_kernel_sha256":LINUX_SHA,"original_board_dtb_sha256":B01_DTB_SHA,
      "qemu_binary_sha256":QEMU_SHA,"linux_load_physical":f"0x{LINUX_PA:x}",
      "dtb_load_physical":f"0x{DTB_PA:x}",
      "qemu_ram_mib":a.ram_mib,
      "original_b01_dtb_guest_ram_reported_mib":2048,
      "arm64_boot_protocol":admitted,
      "memory_size_matches_guest_dtb":a.ram_mib==2048,
      "source_built_kernel_staged_and_entry_handoff_qualified":classified,
      "actual_linux_4_9_uart_observed":r["full"]["actual_linux_version_4_9_uart_observed"],
      "real_nvgpu_driver_initialized":False,"firmware_chain_qualified":False,
      "original_rootfs_booted":False,"physical_jetson_hil":False,
      "results":results
    }
    (a.out/"original-l4t49-handoff.json").write_text(json.dumps(out,sort_keys=True,indent=2)+"\n")
    for x in results:
        print("ORIGINAL_L4T49_NATIVE_ENTRY",x["mode"],"EL3",x["el3_entry_executed"],
              "EL2",x["el2_entry_executed"],"handoff",x["kernel_branch_site_executed"],
              "linux_uart",x["actual_linux_version_4_9_uart_observed"],
              "nvgpu",x["nvgpu_probe_or_firmware_uart_observed"],
              "uart_bytes",x["uart_bytes"])
    if not classified:
        raise RuntimeError("native original Linux memory image/DTB/EL2 handoff or negative not qualified")
    print("INDEPENDENT_ORIGINAL_L4T49_IMAGE_NATIVE_ENTRY_PASS; true Linux startup based on UART only")

if __name__=="__main__":
    main()
