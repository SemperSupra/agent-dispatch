#!/usr/bin/env python3
"""R10 source-verified GNU GPL Nano U-Boot boot-handoff sentinel experiment.

A synthetic AArch64 shim sets X0=UBOOT_NOT_LOADED_FROM_SPL then branches to the
unchanged firmware image. Only a public Tegra X1 QEMU model is exercised.
"""
import json
import re
import struct
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent))
import boot_stall_differential as d
import uboot_execution_probe as base

OUT=Path("out")
SHIM=0x80200000
UBOOT=0x80080000
SENTINEL=0x13578642
SOURCE_MACRO_BLOB="5078d7525abbd57c62c8d6368f763e14f19c1c7f"

def build_shim():
    movz=0xD2800000 | ((SENTINEL & 0xffff)<<5)
    movk=0xF2A00000 | (((SENTINEL >> 16) & 0xffff)<<5)
    offset=UBOOT-(SHIM+8)
    if offset%4 or not -(1<<27) <= offset < (1<<27):
        raise ValueError("AArch64 branch immediate out of range")
    return struct.pack("<III",movz,movk,0x14000000 | ((offset//4)&0x3ffffff))

def handoff_arm(qemu,fw,sh,stopped):
    label="shim-stopped" if stopped else "shim-running"
    tcg=OUT/(label+"-tcg.txt")
    uart=OUT/(label+"-uart.txt")
    monitor=OUT/(label+".qmp")
    if monitor.exists(): monitor.unlink()
    argv=[str(qemu),"-machine","tegrax1","-m","1024",
          "-audio","driver=none","-nodefaults","-display","none","-monitor","none",
          "-serial","file:"+str(uart),"-no-reboot",
          "-qmp","unix:%s,server=on,wait=off"%monitor,
          "-d","in_asm,guest_errors","-D",str(tcg),
          "-dfilter","0x80080000+0x4000,0x80200000+0x100",
          "-global","driver=tegra.evp,property=cpu-reset-vector,value=0x%x"%SHIM,
          "-device","loader,file=%s,addr=0x%x,force-raw=true"%(fw,UBOOT),
          "-device","loader,file=%s,addr=0x%x,force-raw=true"%(sh,SHIM)]
    if stopped: argv.append("-S")
    argv+=["-qtest","stdio"]
    proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,text=True,bufsize=1)
    qmp=None
    try:
        qmp=d.Qmp(monitor)
        before=qmp.registers()
        initial=d.qtest_read(proc,UBOOT)
        if not stopped: time.sleep(0.3)
        after=qmp.registers()
        end=d.qtest_read(proc,UBOOT)
        lsr=d.qtest_read(proc,0x70006014)
    finally:
        if qmp: qmp.close()
        prior=proc.poll()
        if prior is None: proc.terminate()
        try:_,stderr=proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _,stderr=proc.communicate(timeout=5)
        (OUT/(label+"-qemu-stderr.txt")).write_text(stderr[-6000:])
        if monitor.exists(): monitor.unlink()
    if not tcg.exists():
        raise RuntimeError("Missing shim TCG trace")
    original_trace_size=tcg.stat().st_size
    with tcg.open("rb") as fd:
        raw=fd.read(2000000).decode(errors="replace")
    trace_bounded_excerpt=original_trace_size>2000000
    pcs=list(dict.fromkeys(int(m.group(1),16) for m in
          re.finditer(r"(?m)^\s*0x([0-9a-fA-F]+):",raw)))
    excerpt=OUT/(label+"-tcg-excerpt.txt")
    excerpt.write_text(raw[:16000])
    trace_sha=base.digest(tcg)
    tcg.unlink()
    uartb=uart.read_bytes() if uart.exists() else b""
    if len(uartb)>16384:
        uart.write_bytes(uartb[:16384])
        uartb=uartb[:16384]
    return {
      "label":label,"stopped":stopped,"entry_shim_translated":base.trace_contains_pc(raw,SHIM),
      "uboot_original_entry_translated":base.trace_contains_pc(raw,UBOOT),
      "pc_8370c":0x8008370c in pcs,"pc_8371c":0x8008371c in pcs,
      "trace_first_pcs":[hex(x) for x in pcs[:32]],
      "first_word":initial["value"],"last_word":end["value"],
      "pc_before":before["pc0"],"pc_after":after["pc0"],
      "cpu_status_lines":[ln.strip() for ln in after["raw_first_4000"].splitlines()
                         if "PC=" in ln or "PSTATE=" in ln][:5],
      "uart_bytes":len(uartb),"uart_has_uboot_banner":b"U-Boot" in uartb,
      "uart_lsr":hex(lsr["value"]),"trace_sha256":trace_sha,"trace_source_bytes":original_trace_size,
      "trace_excerpt_truncated":trace_bounded_excerpt,
      "uart_sha256":base.digest(uart) if uart.exists() else None,
      "stderr_tail":stderr[-650:],"prior_exit":prior,"cleanup_exit":proc.returncode
    }

def main():
    OUT.mkdir(exist_ok=True)
    report={"schema":"cre.jfl.nano-boot-handoff-sentinel/1","pass":False,
            "fidelity":"QEMU_SOFTWARE_MODEL_ONLY",
            "real_nvidia_firmware_loaded":False,"full_uboot_boot":False,
            "physical_jetson_qualified":False,
            "source":{"u_boot_rev":base.SOURCE_REV,"tegra_qemu_rev":base.QEMU_REV,
                      "macro":"UBOOT_NOT_LOADED_FROM_SPL","macro_value":hex(SENTINEL),
                      "macro_source":"include/spl.h","macro_source_git_blob":SOURCE_MACRO_BLOB},
            "maf_existing_candidates":{"uboot":base.MAF_UBOOT,"qemu":base.MAF_QEMU,
                                       "approved":False,"selected":False}}
    try:
        qemu=base.unique("replay","tegra-qemu-system-aarch64")
        fw=base.unique("firmware","u-boot.bin")
        elf=base.unique("firmware","u-boot.elf")
        manifest=json.loads(base.unique("firmware","verdict.json").read_text())
        if (base.digest(qemu)!=base.QEMU_SHA or base.digest(fw)!=base.UBOOT_SHA or
            fw.stat().st_size!=base.UBOOT_SIZE or manifest.get("board_family")!="nano" or
            manifest.get("source_commit")!=base.SOURCE_REV or
            manifest.get("files",{}).get("u-boot.elf",{}).get("sha256")!=base.digest(elf)):
            raise RuntimeError("Exact public source artifact admission failed")
        layout=base.elf_layout(elf,base.UBOOT_SIZE)
        if layout["entry"]!=UBOOT or layout["base"]!=UBOOT:
            raise RuntimeError("Derived actual U-Boot ELF entry differs from fixed handoff test")
        shim_file=OUT/"original-aarch64-handoff-shim.bin"
        shim_file.write_bytes(build_shim())
        qemu.chmod(qemu.stat().st_mode|0o111)
        d.QEMU=qemu
        baseline=d.run_arm("handoff-reference",fw,UBOOT,UBOOT,UBOOT,False)
        stopped=handoff_arm(qemu,fw,shim_file,True)
        running=handoff_arm(qemu,fw,shim_file,False)
        expected=int.from_bytes(fw.read_bytes()[:4],"little")
        checks={
          "baseline_original_entry_seen":baseline["entry_translated"],
          "stopped_shim_no_instruction_translation":not stopped["entry_shim_translated"],
          "running_shim_instruction_translation":running["entry_shim_translated"],
          "running_unchanged_uboot_entry_translation":running["uboot_original_entry_translated"],
          "original_firmware_ram_unchanged":stopped["first_word"]==expected and
                                            running["last_word"]==expected,
          "baseline_takes_no_magic_early_branch":"0x8008370c" in baseline["first_translated_pcs_within_16k"],
          "baseline_produces_no_banner":not baseline["uart_banner"],
          "shim_takes_documented_magic_branch":running["pc_8371c"] and not running["pc_8370c"],
          "shim_produces_actual_uboot_banner":running["uart_has_uboot_banner"] and running["uart_bytes"]>=6
        }
        report["checks"]=checks
        report["arms"]={"baseline":baseline,"stopped":stopped,"running":running}
        report["shim_sha256"]=base.digest(shim_file)
        report["pass"]=all(checks.values())
        report["verdict"]="HANDOFF_BRANCH_TEST_RECORDED_BOOT_NOT_PROVEN" if report["pass"] else "HANDOFF_TEST_FAILED"
        report["summary"]={
           "baseline_pc":baseline["qmp_after"]["pc0"],
           "handoff_pc":running["pc_after"],
           "baseline_translated_pcs":baseline["first_translated_pcs_within_16k"][:16],
           "handoff_translated_pcs":running["trace_first_pcs"][:24],
           "handoff_reaches_alternate_early_branch":running["pc_8371c"],
           "handoff_reaches_no_magic_branch":running["pc_8370c"],
           "handoff_uart_bytes":running["uart_bytes"],
           "handoff_uart_banner":running["uart_has_uboot_banner"],
           "handoff_uart_preview":(OUT/"shim-running-uart.txt").read_bytes()[:280].decode("utf-8",errors="replace")
        }
    except Exception as exc:
        report["error"]=str(exc)
        report["error_source_stderr"]={p.name:p.read_text(errors="replace")[-1800:] for p in OUT.glob("*-qemu-stderr.txt")}
        report["verdict"]="HANDOFF_UNQUALIFIED"
    (OUT/"handoff-verdict.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:report.get(k) for k in ("pass","verdict","checks","summary","error","error_source_stderr")},indent=2))
    return 0 if report["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
