#!/usr/bin/env python3
"""JFL R10: source-verified Nano U-Boot no-banner diagnostic vs synthetic CPU control.

Uses only exact previously qualified GNU GPL/open QEMU donor artifacts.
Entry translation is NOT retirement, guest boot, silicon, or ROM parity.
"""
import hashlib
import json
from pathlib import Path
import re
import selectors
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "cre_jfl_r9"))
import uboot_execution_probe as r9

OUT = Path("out")
CONTROL_IMAGE = 0x80090000
CONTROL_MARKER = 0x80009000
CONTROL_VALUE = 0xCAFEBEEF
QEMU = None
FW = None
LAYOUT = None

def synthetic_code():
    """Independent 6-instruction AArch64 write+loop, no outside source binary."""
    ins = [
        0x52800000 | (0xBEEF << 5),                  # MOVZ W0, #BEEF
        0x72800000 | (1 << 21) | (0xCAFE << 5),    # MOVK W0, #CAFE, LSL #16
        0xD2800000 | (0x9000 << 5) | 1,            # MOVZ X1, #9000
        0xF2800000 | (1 << 21) | (0x8000 << 5) | 1, # MOVK X1, #8000, LSL #16
        0xB9000020,                                # STR W0, [X1]
        0x14000000,                                # B .
    ]
    return struct.pack("<6I", *ins)

def qtest_read(proc, address):
    if proc.poll() is not None:
        raise RuntimeError("QEMU exited before QTest read")
    request = "readl 0x%08x" % address
    proc.stdin.write(request + "\n")
    proc.stdin.flush()
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        if not sel.select(timeout=6):
            raise RuntimeError("Timed out waiting for QTest read")
    line = proc.stdout.readline().strip()
    match = re.fullmatch(r"OK\s+0x([0-9a-fA-F]+)", line)
    if not match:
        raise RuntimeError("Read QTest acknowledgement invalid: " + repr(line))
    return {"request":request, "response":line, "value":int(match.group(1), 16)}

class Qmp:
    def __init__(self, path):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(2)
        for _ in range(40):
            try:
                self.socket.connect(str(path))
                break
            except (OSError, ConnectionRefusedError):
                time.sleep(0.025)
        else:
            raise RuntimeError("QMP socket not ready")
        self.reader = self.socket.makefile("rb")
        greeting = self.next_message()
        if "QMP" not in greeting:
            raise RuntimeError("QMP greeting missing")
        self.call("qmp_capabilities")
    def next_message(self):
        for _ in range(15):
            raw = self.reader.readline()
            if not raw:
                raise RuntimeError("QMP unexpected EOF")
            value = json.loads(raw.decode())
            if "event" in value:
                continue
            return value
        raise RuntimeError("QMP excess events")
    def call(self, command, arguments=None):
        message = {"execute": command}
        if arguments is not None:
            message["arguments"] = arguments
        self.socket.sendall((json.dumps(message)+"\r\n").encode())
        answer = self.next_message()
        if "return" not in answer:
            raise RuntimeError("QMP command failed: " + repr(answer)[:450])
        return answer["return"]
    def registers(self):
        value = self.call("human-monitor-command", {"command-line": "info registers"})
        if not isinstance(value, str):
            raise RuntimeError("HMP register response not text")
        if len(value) > 75000:
            raise RuntimeError("Unbounded QMP register response")
        # Raw evidence is bounded and unedited except for storage size.
        m = re.search(r"(?mi)\bPC\s*=\s*([0-9a-fx]+)", value)
        return {"raw_first_4000": value[:4000], "pc0": m.group(1) if m else None,
                "response_sha256": hashlib.sha256(value.encode()).hexdigest()}
    def close(self):
        self.reader.close()
        self.socket.close()

def run_arm(name, file, load, entry, readback, stopped):
    stem = "%s-%s" % (name, "stopped" if stopped else "running")
    trace = OUT / (stem + "-tcg.txt")
    serial = OUT / (stem + "-uart.txt")
    monitor = OUT / (stem + ".qmp")
    if monitor.exists():
        monitor.unlink()
    argv = [
        str(QEMU), "-machine", "tegrax1", "-m", "1024",
        "-audio", "driver=none", "-nodefaults", "-display", "none",
        "-monitor", "none", "-serial", "file:"+str(serial), "-no-reboot",
        "-qmp", "unix:%s,server=on,wait=off" % monitor,
        "-d", "in_asm,guest_errors", "-D", str(trace),
        "-dfilter", "0x%x+0x4000" % entry,
        "-global", "driver=tegra.evp,property=cpu-reset-vector,value=0x%x" % entry,
        "-device", "loader,file=%s,addr=0x%x,force-raw=true" % (file, load)
    ]
    if stopped:
        argv.append("-S")
    argv += ["-qtest", "stdio"]
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, bufsize=1)
    qmp = None
    try:
        qmp = Qmp(monitor)
        pre_regs = qmp.registers()
        pre = qtest_read(proc, readback)
        if not stopped:
            time.sleep(1)
        post_regs = qmp.registers()
        post = qtest_read(proc, readback)
        uart_lsr = qtest_read(proc, 0x70006014)
    finally:
        if qmp is not None:
            qmp.close()
        previous_exit = proc.poll()
        if previous_exit is None:
            proc.terminate()
        try:
            _, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, stderr = proc.communicate(timeout=5)
    if not trace.exists() or trace.stat().st_size > 2_000_000:
        raise RuntimeError("Missing/unbounded 16KiB filtered TCG trace for "+stem+
                           " bytes "+str(trace.stat().st_size if trace.exists() else None))
    raw = trace.read_text(errors="replace")
    entry_seen = r9.trace_contains_pc(raw, entry)
    pcs = [int(m.group(1),16) for m in
           re.finditer(r"(?m)^\s*0x([0-9a-fA-F]+):",raw)]
    unique_pcs = list(dict.fromkeys(pcs))
    if len(unique_pcs)>256:
        unique_pcs = unique_pcs[:256]
    excerpt = OUT / (stem + "-tcg-excerpt.txt")
    excerpt.write_text(raw[:24000])
    trace_hash = r9.digest(trace)
    trace.unlink()
    uart = serial.read_bytes() if serial.exists() else b""
    if len(uart)>16384:
        serial.write_bytes(uart[:16384])
        uart=uart[:16384]
    return {
        "arm":stem, "stopped":stopped, "entry":hex(entry), "base":hex(load),
        "qtest_pre":pre, "qtest_post":post, "uart_lsr":uart_lsr,
        "qmp_before":pre_regs, "qmp_after":post_regs,
        "entry_translated":entry_seen,
        "unique_pc_count_within_16k":len(set(pcs)),
        "first_translated_pcs_within_16k":[hex(x) for x in unique_pcs[:60]],
        "trace_bytes":len(raw.encode()), "trace_sha256":trace_hash,
        "uart_bytes":len(uart), "uart_banner":b"U-Boot" in uart,
        "uart_sha256":r9.digest(serial) if serial.exists() else None,
        "qemu_prior_exit":previous_exit, "qemu_final_exit":proc.returncode,
        "stderr_tail":stderr[-1500:], "argv":argv
    }

def main():
    global QEMU, FW, LAYOUT
    OUT.mkdir(exist_ok=True)
    report = {
        "schema":"cre.jfl.nano-boot-stall-differential/1",
        "pass":False,
        "verdict":"UNQUALIFIED",
        "hardware_qualified":False,
        "boot_completed":False,
        "stock_nvidia_firmware_used":False,
        "source_bootloader":"u-boot/u-boot",
        "source_rev":r9.SOURCE_REV,
        "source_qemu":"yellows8/tegra_qemu",
        "qemu_rev":r9.QEMU_REV,
        "existing_maf_candidates":{"uboot":r9.MAF_UBOOT,"qemu":r9.MAF_QEMU,
                                   "approved":False, "published_oci":False},
        "runner_fidelity":"QEMU software model; no physical board/ROM or instruction retirement"
    }
    try:
        QEMU = r9.unique("replay","tegra-qemu-system-aarch64")
        FW = r9.unique("firmware","u-boot.bin")
        elf = r9.unique("firmware","u-boot.elf")
        manifest = json.loads(r9.unique("firmware","verdict.json").read_text())
        if (r9.digest(QEMU)!=r9.QEMU_SHA or r9.digest(FW)!=r9.UBOOT_SHA or
            FW.stat().st_size!=r9.UBOOT_SIZE or
            manifest.get("source_commit")!=r9.SOURCE_REV or
            manifest.get("board_family")!="nano" or
            manifest.get("files",{}).get("u-boot.bin",{}).get("sha256")!=r9.UBOOT_SHA or
            manifest.get("files",{}).get("u-boot.elf",{}).get("sha256")!=r9.digest(elf)):
            raise RuntimeError("Previously accepted open-source artifact SHA/manifest pin mismatch")
        QEMU.chmod(QEMU.stat().st_mode | 0o111)
        LAYOUT = r9.elf_layout(elf,FW.stat().st_size)
        synthetic = OUT / "synthetic-aarch64-write-loop.bin"
        synthetic.write_bytes(synthetic_code())
        report["input"] = {"qemu_sha256":r9.QEMU_SHA,"uboot_sha256":r9.UBOOT_SHA,
                           "elf":LAYOUT,"synthetic_control_sha256":r9.digest(synthetic)}
        control_stopped=run_arm("control",synthetic,CONTROL_IMAGE,CONTROL_IMAGE,CONTROL_MARKER,True)
        control_running=run_arm("control",synthetic,CONTROL_IMAGE,CONTROL_IMAGE,CONTROL_MARKER,False)
        nano_stopped=run_arm("nano",FW,LAYOUT["base"],LAYOUT["entry"],LAYOUT["base"],True)
        nano_running=run_arm("nano",FW,LAYOUT["base"],LAYOUT["entry"],LAYOUT["base"],False)
        report["arms"]=[control_stopped,control_running,nano_stopped,nano_running]
        baseline = control_stopped["qtest_post"]["value"]==0
        effect = control_running["qtest_post"]["value"]==CONTROL_VALUE
        bootstrap=(control_running["entry_translated"] and
                   not control_stopped["entry_translated"])
        ub_entry=(nano_running["entry_translated"] and
                  not nano_stopped["entry_translated"])
        nano_first = struct.unpack("<I", FW.read_bytes()[:4])[0]
        load=(nano_stopped["qtest_pre"]["value"]==nano_first and
              nano_running["qtest_pre"]["value"]==nano_first)
        report["claims"] = {
            "synthetic_marker_initially_zero":baseline,
            "synthetic_marker_written_by_guest_when_running":effect,
            "synthetic_entry_translated_only_running":bootstrap,
            "uboot_entry_translated_only_running":ub_entry,
            "uboot_guest_loaded_first_word_verified":load,
            "uboot_banner_observed":nano_running["uart_banner"],
            "bare_metal_uboot_boot_proven":False
        }
        report["pass"]=all((baseline,effect,bootstrap,ub_entry,load))
        report["verdict"]=("SYNTHETIC_GUEST_EFFECT_CONFIRMED_NANO_ENTRY_NO_BANNER"
                           if report["pass"] and not nano_running["uart_banner"] else
                           "DIFFERENTIAL_UNQUALIFIED_OR_BANNER_NEW")
    except Exception as exc:
        report["error"]=str(exc)
    # Never publish boot artifact bytes or a private runtime/host identifier.
    (OUT/"verdict.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    console={k:report.get(k) for k in ("pass","verdict","claims","error")}
    if len(report.get("arms",[]))==4:
        c0,c1,n0,n1=report["arms"]
        console["live_diagnostic"]={
            "control_pc_stopped":c0["qmp_after"]["pc0"],
            "control_pc_running":c1["qmp_after"]["pc0"],
            "uboot_pc_stopped":n0["qmp_after"]["pc0"],
            "uboot_pc_running":n1["qmp_after"]["pc0"],
            "uboot_elf_entry":hex(LAYOUT["entry"]),
            "uboot_translated_pc_count_first_16k":n1["unique_pc_count_within_16k"],
            "uboot_first_24_translated_pcs":n1["first_translated_pcs_within_16k"][:24],
            "uboot_uart_bytes":n1["uart_bytes"],
            "uboot_uart_line_status":hex(n1["uart_lsr"]["value"]),
            "uboot_stderr":n1["stderr_tail"][:700],
            "uboot_qmp_register_lines":[line.strip() for line in n1["qmp_after"]["raw_first_4000"].splitlines()
                if re.search(r"(?i)\b(?:PSTATE|SPSR|ESR|ELR|FAR|VBAR|SCTLR|PC=|CurrentEL)\b",line)][:32],
            "uboot_tcg_first_60_lines":(OUT/"nano-running-tcg-excerpt.txt").read_text(errors="replace").splitlines()[:60]
        }
    print(json.dumps(console,indent=2))
    return 0 if report["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
