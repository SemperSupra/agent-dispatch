#!/usr/bin/env python3
"""R11 read-only post-banner and QMP memory-size census on pinned public QEMU.

GPL U-Boot + source-defined original AArch64 handoff, independent memory
configs. No guest command injection, physical target, vendor binary or flash.
"""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"cre_jfl_r10"))
import boot_handoff_probe as handoff
import boot_stall_differential as cpu
import uboot_execution_probe as base

def serial_bytes(path):
    if not path.exists():
        return b""
    with path.open("rb") as f:
        return f.read(32769)

def sample_serial(path, target, qmp, start):
    b=serial_bytes(path)
    regs=qmp.registers()
    text=b[:32768].decode("utf-8",errors="replace")
    m=re.search(r"(?m)^DRAM:\s*(.+)$",text)
    return {
      "target_seconds":target,"host_monotonic_elapsed_seconds":round(time.monotonic()-start,3),
      "uart_bytes_captured":min(len(b),32768),
      "uart_over_capture_bound":len(b)>32768,
      "uart_sha256":None if not path.exists() else base.digest(path),
      "banner":bool(re.search(r"U-Boot\s+2026\.10",text)),
      "reported_dram":m.group(1).strip() if m else None,
      "console_prompt_observed":bool(re.search(r"Tegra210 \(P3450-0000\) #",text)),
      "cpu_pc_sample":regs["pc0"],
      "qmp_register_sha256":regs["response_sha256"]
    }

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--memory-mib",type=int,choices=(512,1024),required=True)
    parser.add_argument("--out",type=Path,required=True)
    a=parser.parse_args()
    out=a.out
    out.mkdir(parents=True,exist_ok=True)
    verdict={
        "schema":"cre.jfl.post-banner-memory-census/1",
        "pass":False,"verdict":"UNQUALIFIED",
        "configured_memory_mib":a.memory_mib,
        "source_uboot_commit":base.SOURCE_REV,
        "source_qemu_commit":base.QEMU_REV,
        "source_handoff_macro":"UBOOT_NOT_LOADED_FROM_SPL",
        "source_handoff_value":hex(handoff.SENTINEL),
        "source_artifact_candidates":{"uboot":base.MAF_UBOOT,"qemu":base.MAF_QEMU,
                                       "foundry_approved":False,"oci_published":False},
        "physical_nvidia_jetson":False,"physical_ram_correlated":False,
        "full_boot_or_interactive_prompt_proven":False,
        "host_clock_is_guest_clock":False,"event_loss_measured":False
    }
    qmp=None
    proc=None
    sock=out/"monitor.qmp"
    serial=out/"uart.txt"
    try:
        qemu=base.unique("replay","tegra-qemu-system-aarch64")
        fw=base.unique("firmware","u-boot.bin")
        elf=base.unique("firmware","u-boot.elf")
        manifest=json.loads(base.unique("firmware","verdict.json").read_text())
        if (base.digest(qemu)!=base.QEMU_SHA or base.digest(fw)!=base.UBOOT_SHA or
            fw.stat().st_size!=base.UBOOT_SIZE or manifest.get("board_family")!="nano" or
            manifest.get("source_commit")!=base.SOURCE_REV or
            manifest.get("files",{}).get("u-boot.elf",{}).get("sha256")!=base.digest(elf)):
            raise RuntimeError("Existing verified public GNU GPL artifact identity mismatch")
        layout=base.elf_layout(elf,fw.stat().st_size)
        if layout["base"]!=handoff.UBOOT or layout["entry"]!=handoff.UBOOT:
            raise RuntimeError("U-Boot image base/entry changed from accepted exact source")
        shim=out/"original-handoff-shim.bin"
        shim.write_bytes(handoff.build_shim())
        qemu.chmod(qemu.stat().st_mode | 0o111)
        if sock.exists(): sock.unlink()
        argv=[str(qemu),"-machine","tegrax1","-m",str(a.memory_mib),
            "-audio","driver=none","-nodefaults","-display","none","-monitor","none",
            "-serial","file:"+str(serial),"-no-reboot",
            "-qmp","unix:%s,server=on,wait=off"%sock,
            "-global","driver=tegra.evp,property=cpu-reset-vector,value=0x%x"%handoff.SHIM,
            "-device","loader,file=%s,addr=0x%x,force-raw=true"%(fw,handoff.UBOOT),
            "-device","loader,file=%s,addr=0x%x,force-raw=true"%(shim,handoff.SHIM),
            "-qtest","stdio"]
        verdict["exact_guest_firmware_sha256"]=base.UBOOT_SHA
        verdict["exact_emulator_sha256"]=base.QEMU_SHA
        verdict["shim_sha256"]=base.digest(shim)
        verdict["qemu_argv"]=argv
        proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE,text=True,bufsize=1)
        qmp=cpu.Qmp(sock)
        mem=qmp.call("query-memory-size-summary")
        if not isinstance(mem,dict) or not isinstance(mem.get("base-memory"),int):
            raise RuntimeError("QMP memory size response missing base-memory")
        verdict["qmp_memory_size_summary"]=mem
        before=cpu.qtest_read(proc,handoff.UBOOT)
        expected=struct.unpack_from("<I",fw.read_bytes(),0)[0]
        if before["value"]!=expected:
            raise RuntimeError("Loaded unchanged U-Boot first word not observed by QTest")
        start=time.monotonic()
        checkpoints=[]
        for target in (0.3,1.0,3.0,6.0):
            if proc.poll() is not None:
                raise RuntimeError("QEMU terminated before scheduled observation at %ss"%target)
            remaining=target-(time.monotonic()-start)
            if remaining>0:
                time.sleep(remaining)
            checkpoints.append(sample_serial(serial,target,qmp,start))
        after=cpu.qtest_read(proc,handoff.UBOOT)
        verdict["qtest_guest_firmware_before"]=hex(before["value"])
        verdict["qtest_guest_firmware_after"]=hex(after["value"])
        verdict["host_time_samples"]=checkpoints
        data=serial_bytes(serial)
        if len(data)>32768:
            raise RuntimeError("Console evidence exceeded 32KiB capture guard")
        text=data.decode("utf-8",errors="replace")
        verdict["uart_console_utf8"]=text
        verdict["uart_console_bytes"]=len(data)
        banner=bool(re.search(r"U-Boot\s+2026\.10",text))
        verdict["observed_uboot_banner"]=banner
        verdict["uboot_reported_dram"]=checkpoints[-1]["reported_dram"]
        verdict["observed_interactive_prompt"]=checkpoints[-1]["console_prompt_observed"]
        verdict["host_qmp_configured_memory_equal"]=mem["base-memory"]==a.memory_mib*1048576
        verdict["pass"]=(banner and len(checkpoints)==4 and before["value"]==after["value"]==expected)
        verdict["verdict"]="READ_ONLY_MODEL_SERIAL_MEMORY_CENSUS_ACCEPTED" if verdict["pass"] else "NO_BANNER_OR_IDENTITY_MISMATCH"
    except Exception as error:
        verdict["error"]=str(error)
    finally:
        if qmp:
            qmp.close()
        if proc:
            prior=proc.poll()
            if prior is None:
                proc.terminate()
            try:
                _,stderr=proc.communicate(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                _,stderr=proc.communicate(timeout=4)
            verdict["qemu_exit_before_cleanup"]=prior
            verdict["qemu_exit_after_cleanup"]=proc.returncode
            verdict["qemu_stderr_tail"]=stderr[-1200:]
        if sock.exists(): sock.unlink()
        (out/"verdict.json").write_text(json.dumps(verdict,sort_keys=True,indent=2)+"\n")
        print(json.dumps({k:verdict.get(k) for k in
          ("pass","verdict","configured_memory_mib","qmp_memory_size_summary","host_qmp_configured_memory_equal",
           "uboot_reported_dram","uart_console_bytes","observed_interactive_prompt","host_time_samples","qemu_exit_before_cleanup","qemu_exit_after_cleanup","qemu_stderr_tail","error")},indent=2))
    return 0 if verdict["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
