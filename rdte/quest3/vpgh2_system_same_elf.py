#!/usr/bin/env python3
"""VP-GH2: public generated same AArch64 ELF under full-system QEMU TCG + Ghidra.

A bounded bare-metal test ELF is compiled by the runner. Ghidra independently
recovers its static function, nm/ELF load identity is checked, QEMU GDB sees
the guest execute that entry, TCG plugin observes actual instruction callback,
and QMP reads a deliberate marker effect from the same owned VM physical RAM.
No proprietary target, Android/Horizon, physical Quest, firmware or attestation.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import time

SCHEMA = "quest3.vpgh2.same-elf/1"
PLUGIN_SCHEMA = "quest3.vpgh2.qemu-exec/1"
QEMU_HEADER_BLOB = "4daab6efd291214fab935ee3d44fad95f28152ee"
GHIDRA_EXPORTER_BLOB = "c1a21f15f265ad07dd054652a54c4b18f2374e71"
TARGET = "gh2_target"
BASE = 0x40080000
MARKER = 0x40081000
EXPECTED_MARKER = (0x42).to_bytes(8, "little")
ASM = r"""
.section .text
.balign 16
.globl _start
.type _start, %function
_start:
    bl gh2_target
    b gh2_halt
.size _start, . - _start

.globl gh2_target
.type gh2_target, %function
gh2_target:
    adrp x1, gh2_marker
    add x1, x1, :lo12:gh2_marker
    mov x0, #0x42
    str x0, [x1]
    ret
.size gh2_target, . - gh2_target

.globl gh2_halt
.type gh2_halt, %function
gh2_halt:
    wfe
    b gh2_halt
.size gh2_halt, . - gh2_halt

.section .data
.balign 8
.globl gh2_marker
.type gh2_marker, %object
gh2_marker:
    .quad 0
.size gh2_marker, . - gh2_marker
"""
LINKER = r"""ENTRY(_start)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  . = 0x40080000;
  .text : { *(.text*) } :text
  .rodata : { *(.rodata*) } :text
  . = 0x40081000;
  .data : { *(.data*) } :data
  .bss : { *(.bss*) } :data
}
"""

def must(ok, why):
    if not ok:
        raise ValueError(why)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def blob(b):
    return hashlib.sha1(("blob %d\0" % len(b)).encode() + b).hexdigest()

def run_cmd(args, timeout=60, **kwargs):
    r = subprocess.run(args, capture_output=True, timeout=timeout, **kwargs)
    if r.returncode:
        raise RuntimeError("native command rejected " + str(args[:5]) +
                           ": " + r.stderr[-2000:].decode("utf-8", "replace"))
    return r

def exact_symbol(nm):
    hits = re.findall(r"(?m)^([a-fA-F0-9]+)\s+([a-fA-F0-9]+)\s+[Tt]\s+" +
                      TARGET + r"$", nm)
    must(len(hits) == 1, "unique original nm symbol absent/ambiguous")
    address, length = (int(s, 16) for s in hits[0])
    must(BASE <= address < BASE + 4096 and
         address % 4 == 0 and 4 <= length <= 256, "invalid target native address")
    return address, length

def inspect_elf(binary, target):
    must(len(binary) >= 128 and binary[:6] == b"\x7fELF\x02\x01" and
         struct.unpack_from("<H", binary, 18)[0] == 183,
         "not original AArch64 ELF64 little-endian")
    e_type = struct.unpack_from("<H", binary, 16)[0]
    entry = struct.unpack_from("<Q", binary, 24)[0]
    phoff = struct.unpack_from("<Q", binary, 32)[0]
    phentsize = struct.unpack_from("<H", binary, 54)[0]
    phnum = struct.unpack_from("<H", binary, 56)[0]
    must(e_type == 2 and entry == BASE and phentsize == 56 and 1 <= phnum <= 8,
         "ELF type/entry/segments do not match test loader contract")
    segments = []
    for i in range(phnum):
        off = phoff + i * phentsize
        must(off + 56 <= len(binary), "ELF program header truncated")
        typ, flags, offset, vaddr, paddr, filesize, memsize, alignment = struct.unpack_from(
            "<IIQQQQQQ", binary, off)
        if typ == 1:
            must(offset + filesize <= len(binary) and filesize <= memsize and
                 vaddr == paddr, "ELF segments cannot be identity mapped")
            segments.append({"physical_address": paddr, "virtual_address": vaddr,
                             "mem_size": memsize, "file_size": filesize,
                             "flags": flags})
    must(len(segments) == 2 and
         any(s["physical_address"] <= target < s["physical_address"] +
             s["file_size"] and s["flags"] & 1 for s in segments) and
         any(s["physical_address"] <= MARKER < s["physical_address"] +
             s["file_size"] and s["flags"] & 2 for s in segments),
         "original ELF symbol/marker physical load map unverified")
    return {"entry": entry, "segments": segments}

def parse_ghidra(x, target, size):
    must(isinstance(x, dict) and set(x) ==
         {"schema", "image_base", "executable_format", "functions"},
         "Ghidra envelope mismatch")
    must(x["schema"] == "ghidra-function-ranges/v1" and
         "ELF" in x["executable_format"] and
         str(x["image_base"]).isdigit(), "Ghidra static source identity mismatch")
    functions = x["functions"]
    must(isinstance(functions, list) and 1 <= len(functions) <= 1024,
         "Ghidra unbounded function export")
    matches = [f for f in functions if f.get("name") == TARGET]
    must(len(matches) == 1, "Ghidra target ambiguous/absent")
    fn = matches[0]
    must(set(fn) == {"name", "entry", "ranges"} and
         str(fn["entry"]) == str(target) and
         isinstance(fn["ranges"], list) and 1 <= len(fn["ranges"]) <= 32,
         "Ghidra original target entry mismatched cross-NM")
    found = False
    last = -1
    for interval in fn["ranges"]:
        must(set(interval) == {"start", "end_exclusive"}, "Ghidra range malformed")
        start, end = int(interval["start"]), int(interval["end_exclusive"])
        must(target <= start < end <= target + size and start >= last,
             "Ghidra interval escapes symbol/overlaps")
        last = end
        found |= start <= target < end
    must(found, "Ghidra has not identified target entry body")
    return {"static_target": target, "image_base": int(x["image_base"]),
            "interval_count": len(fn["ranges"]), "target_entry_in_body": True}

def parse_plugin(text, target):
    first = re.findall(r"(?m)^VP_GH2_TARGET_PC_EXEC:(0x[0-9a-f]+)$", text)
    reports = re.findall(r"(?m)^VP_GH2_FINAL:(\{[^\n]+\})$", text)
    must(len(first) == len(reports) == 1, "missing or duplicated TCG executed-PC witness")
    data = json.loads(reports[0])
    must(data.get("schema") == PLUGIN_SCHEMA and data.get("scope") ==
         "synthetic-full-system-TCG-not-silicon" and
         int(first[0], 16) == target and data.get("target_pc") == target and
         all(type(data.get(k)) is int and data[k] > 0 for k in (
             "translated_target", "executed_target_insns",
             "observed_tb_execution_callbacks")),
         "incorrect TCG callback identity, timing or provenance")
    return data

def checked_receipt(x):
    must(isinstance(x, dict) and set(x) == {
        "schema", "scope", "elf_sha256", "plugin_sha256",
        "qemu_binary_sha256", "ghidra_export_sha256",
        "static_target_pc", "nm_symbol_size", "ghidra_target_pc",
        "gdb_breakpoint_pc", "plugin_target_pc", "plugin_executed_insns",
        "qmp_marker_before", "qmp_marker_after",
        "vm_retired_cleanly", "producer_vantages"}, "receipt envelope altered")
    must(x["schema"] == SCHEMA and x["scope"] ==
         "same-ELF-public-arm64-full-system-QEMU-TCG-static-dynamic-correlation",
         "receipt scope mismatch")
    hashes = ("elf_sha256", "plugin_sha256", "qemu_binary_sha256", "ghidra_export_sha256")
    for h in hashes:
        value = x[h]
        must(isinstance(value, str) and len(value) == 64 and
             all(y in "0123456789abcdef" for y in value), "digest absent/malformed")
    va = x["static_target_pc"]
    must(type(va) is int and va % 4 == 0 and BASE <= va < BASE + 4096 and
         x["nm_symbol_size"] in range(4, 257) and
         x["ghidra_target_pc"] == va and
         x["gdb_breakpoint_pc"] == va and x["plugin_target_pc"] == va and
         type(x["plugin_executed_insns"]) is int and x["plugin_executed_insns"] > 0,
         "no exact same-ELF runtime PC join")
    must(x["qmp_marker_before"] == sha(b"\0" * 8) and
         x["qmp_marker_after"] == sha(EXPECTED_MARKER) and
         x["vm_retired_cleanly"] is True, "QMP effect/lifecycle not verified")
    must(x["producer_vantages"] ==
         ["elf-nm", "ghidra-headless", "qemu-gdb-remote",
          "qemu-tcg-plugin", "qmp-physical-ram", "host-process"],
         "producer identity falsified")
    return True

def selftest():
    valid = {"schema": SCHEMA, "scope":
             "same-ELF-public-arm64-full-system-QEMU-TCG-static-dynamic-correlation",
             "elf_sha256": "a" * 64, "plugin_sha256": "b" * 64,
             "qemu_binary_sha256": "c" * 64, "ghidra_export_sha256": "d" * 64,
             "static_target_pc": BASE + 8, "nm_symbol_size": 20,
             "ghidra_target_pc": BASE + 8, "gdb_breakpoint_pc": BASE + 8,
             "plugin_target_pc": BASE + 8, "plugin_executed_insns": 1,
             "qmp_marker_before": sha(b"\0" * 8),
             "qmp_marker_after": sha(EXPECTED_MARKER),
             "vm_retired_cleanly": True,
             "producer_vantages": ["elf-nm", "ghidra-headless", "qemu-gdb-remote",
                                   "qemu-tcg-plugin", "qmp-physical-ram", "host-process"]}
    assert checked_receipt(valid)
    muts = []
    for key in ("schema", "scope", "elf_sha256", "plugin_sha256",
                "ghidra_export_sha256", "qemu_binary_sha256"):
        x = copy.deepcopy(valid); x[key] = "bad"; muts.append(x)
    for key, value in (("nm_symbol_size", 0), ("static_target_pc", BASE + 4),
                       ("ghidra_target_pc", BASE + 12),
                       ("gdb_breakpoint_pc", BASE + 12),
                       ("plugin_target_pc", BASE + 12),
                       ("plugin_executed_insns", 0),
                       ("qmp_marker_before", "wrong"),
                       ("qmp_marker_after", "wrong"),
                       ("vm_retired_cleanly", False),
                       ("producer_vantages", ["host-claim"])):
        x = copy.deepcopy(valid); x[key] = value; muts.append(x)
    x = copy.deepcopy(valid); x["private_firmware"] = "not-allowed"; muts.append(x)
    for i, bad in enumerate(muts):
        try:
            checked_receipt(bad)
        except ValueError:
            pass
        else:
            raise AssertionError(f"false evidence admitted case {i}")
    assert exact_symbol("0000000040080008 0000000000000014 T gh2_target") == (BASE+8, 20)
    g = {"schema": "ghidra-function-ranges/v1", "image_base": str(BASE),
         "executable_format": "Executable and Linking Format (ELF)",
         "functions": [{"name":TARGET, "entry":str(BASE+8),
                        "ranges":[{"start":str(BASE+8),
                                   "end_exclusive":str(BASE+28)}]}]}
    assert parse_ghidra(g, BASE+8, 20)["target_entry_in_body"]
    g["functions"][0]["entry"] = str(BASE+12)
    try:
        parse_ghidra(g, BASE+8, 20)
    except ValueError:
        pass
    else:
        raise AssertionError("incorrect Ghidra static entry accepted")
    print(f"VP_GH2_OFFLINE_ORACLE:PASS one receipt positive/{len(muts)+1} altered refusals")

class SocketLine:
    def __init__(self, path, proc):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(8)
        until = time.monotonic() + 8
        while True:
            must(proc.poll() is None, "QEMU failed before sensor connection")
            try:
                self.socket.connect(str(path))
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if time.monotonic() >= until:
                    raise TimeoutError("owned QEMU sensor socket unavailable")
                time.sleep(0.05)
    def line(self):
        raw = bytearray()
        while True:
            b = self.socket.recv(1)
            must(bool(b), "QMP disconnected")
            if b == b"\n":
                return json.loads(raw)
            raw += b
            must(len(raw) < 1024 * 1024, "QMP unbounded response")
    def close(self):
        self.socket.close()

class QMP(SocketLine):
    def __init__(self, path, proc):
        super().__init__(path, proc)
        must("QMP" in self.line(), "QMP greeting missing")
        self.records=[]
        self.serial=0
        self.cmd("qmp_capabilities")
    def cmd(self, name, args=None):
        self.serial += 1
        msg={"execute":name,"id":f"gh2-{self.serial}"}
        if args is not None:
            msg["arguments"] = args
        self.socket.sendall((json.dumps(msg)+"\n").encode())
        for _ in range(32):
            answer=self.line()
            if "event" in answer:
                self.records.append({"kind":"async-event","event":answer})
                continue
            self.records.append({"kind":"command-reply",
                "tx":{**msg,"arguments":{
                    k:(Path(v).name if k=="filename" else v)
                    for k,v in (args or {}).items()}},
                "rx":answer})
            must(answer.get("id")==msg["id"] and "return" in answer and
                 "error" not in answer, "QMP command failed or unmatched")
            return answer["return"]
        raise ValueError("unbounded asynchronous QMP events")

class RSP:
    def __init__(self, path, proc, target):
        self.socket=socket.socket(socket.AF_UNIX)
        self.socket.settimeout(8)
        until=time.monotonic()+8
        while True:
            must(proc.poll() is None, "QEMU died before debugger connection")
            try:
                self.socket.connect(str(path)); break
            except (FileNotFoundError,ConnectionRefusedError):
                if time.monotonic()>until: raise TimeoutError("GDB Unix socket unavailable")
                time.sleep(.05)
        self.target=target
        self.records=[]
    def send(self, command, need_response=True):
        allowed=("qSupported","?","p20",f"Z0,{self.target:x},4",
                 f"z0,{self.target:x},4","c")
        must(command in allowed,"unadmitted GDB operation")
        data=command.encode("ascii")
        self.socket.sendall(b"$"+data+b"#"+("%02x"%(sum(data)&255)).encode())
        must(self.socket.recv(1)==b"+","GDB did not ACK command")
        if not need_response:
            self.records.append({"tx":command,"rx":"pending-continue"})
            return None
        while True:
            c=self.socket.recv(1)
            must(c,"GDB disconnected awaiting stop reply")
            if c==b"$":break
            must(c==b"+","GDB unexpected protocol marker")
        raw=bytearray()
        while True:
            c=self.socket.recv(1)
            must(c,"GDB truncated packet")
            if c==b"#":break
            raw+=c
            must(len(raw)<65536,"GDB unbounded packet")
        chk=self.socket.recv(2)
        must(chk.lower()==("%02x"%(sum(raw)&255)).encode(),"GDB invalid checksum")
        self.socket.sendall(b"+")
        reply=raw.decode("ascii")
        self.records.append({"tx":command,"rx":reply[:1024]})
        return reply
    def close(self):
        self.socket.close()

def actual_gdb_pc(rsp):
    raw=rsp.send("p20")
    must(len(raw)==16 and re.fullmatch(r"[a-fA-F0-9]{16}",raw),
         "GDB PC not exact AArch64 register")
    return int.from_bytes(bytes.fromhex(raw),"little")

def native(out,ghidra_home):
    must(not out.exists(),"refuse to overwrite original evidence directory")
    out.mkdir(parents=True, mode=0o700)
    try:
        root=Path(__file__).parent
        exporter=root/"gh2"/"ReversingExportFunctions.java"
        header=root/"vendor"/"qemu-8.2.2"/"qemu-plugin.h"
        must(blob(exporter.read_bytes())==GHIDRA_EXPORTER_BLOB and
             blob(header.read_bytes())==QEMU_HEADER_BLOB,
             "qualified Ghidra exporter/QEMU plugin header original bytes changed")
        asm=out/"baremetal.s"; asm.write_text(ASM)
        lds=out/"baremetal.ld"; lds.write_text(LINKER)
        obj=out/"baremetal.o"; elf=out/"baremetal.elf"
        run_cmd(["aarch64-linux-gnu-as","-o",str(obj),str(asm)])
        run_cmd(["aarch64-linux-gnu-ld","-T",str(lds),"-o",str(elf),str(obj)])
        nm_txt=run_cmd(["aarch64-linux-gnu-nm","-n","-S","--defined-only",str(elf)]).stdout.decode()
        (out/"nm.txt").write_text(nm_txt)
        target,size=exact_symbol(nm_txt)
        layout=inspect_elf(elf.read_bytes(),target)
        (out/"elf-layout.json").write_text(json.dumps(layout,indent=2,sort_keys=True)+"\n")
        c=root/"vpgh2_system_same_elf_plugin.c"
        plugin=out/"vpgh2.so"
        run_cmd(["cc","-O2","-std=gnu11","-Wall","-Wextra","-Werror",
                 "-fPIC","-shared","-fvisibility=hidden","-I",str(root),
                 "-o",str(plugin),str(c)])
        analyze=ghidra_home/"support"/"analyzeHeadless"
        must(analyze.is_file(),"Ghidra headless unavailable")
        project=out/"ghidra-project";project.mkdir()
        ghidra_file=out/"ghidra-export.json"
        run_cmd([str(analyze),str(project),"vpgh2",
                 "-import",str(elf),"-scriptPath",str(exporter.parent),
                 "-postScript",exporter.name,str(ghidra_file),
                 "-max-cpu","2","-analysisTimeoutPerFile","120",
                 "-deleteProject"],timeout=240)
        must(ghidra_file.is_file() and ghidra_file.stat().st_size<2*1024*1024,
             "no bounded Ghidra exported source metadata")
        gh=parse_ghidra(json.loads(ghidra_file.read_text()),target,size)
        with tempfile.TemporaryDirectory(prefix="vpgh2-qemu-") as work:
            scratch=Path(work)
            qmp= scratch/"qmp.sock";gdb=scratch/"gdb.sock"
            command=["qemu-system-aarch64","-machine","virt","-cpu","cortex-a57",
                     "-smp","1","-m","256","-accel","tcg",
                     "-nodefaults","-nic","none","-display","none",
                     "-serial","none","-monitor","none","-no-reboot","-S",
                     "-kernel",str(elf),"-plugin",f"{plugin},target=0x{target:x}",
                     "-qmp",f"unix:{qmp},server=on,wait=off",
                     "-chardev",f"socket,path={gdb},server=on,wait=off,id=gh2gdb",
                     "-gdb","chardev:gh2gdb"]
            vm=subprocess.Popen(command,stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            ctrl=debug=None
            try:
                ctrl=QMP(qmp,vm)
                status=ctrl.cmd("query-status")
                must(status.get("running") is False,"VM did not begin paused")
                before=out/"qmp-before.bin"
                ctrl.cmd("pmemsave",{"val":MARKER,"size":8,"filename":str(before)})
                must(before.read_bytes()==b"\0"*8,"marker not zero before guest execution")
                debug=RSP(gdb,vm,target)
                must(debug.send("qSupported")!="","GDB negotiation empty")
                must(debug.send("?").startswith(("T","S")),"GDB initial stop missing")
                must(debug.send(f"Z0,{target:x},4")=="OK","synthetic targeted breakpoint missing")
                signal=debug.send("c")
                must(signal.startswith(("T05","S05")),"no actual target entry breakpoint hit")
                pc=actual_gdb_pc(debug)
                must(pc==target,"GDB stop PC differs from original ELF symbol")
                must(debug.send(f"z0,{target:x},4")=="OK","target breakpoint removal failed")
                debug.send("c",need_response=False)
                time.sleep(0.4)
                ctrl.cmd("stop")
                must(ctrl.cmd("query-status").get("running") is False,
                     "QMP did not confirm re-paused guest")
                after=out/"qmp-after.bin"
                ctrl.cmd("pmemsave",{"val":MARKER,"size":8,"filename":str(after)})
                must(after.read_bytes()==EXPECTED_MARKER,
                     "actual guest physical marker effect not observed")
                ctrl.cmd("quit")
                stdout,stderr=vm.communicate(timeout=10)
                must(vm.returncode==0,"QEMU did not retire cleanly")
            except Exception:
                if vm.poll() is None:
                    vm.kill()
                stdout,stderr=vm.communicate(timeout=10)
                raise
            finally:
                (out/"qemu.stderr").write_bytes(stderr if 'stderr' in locals() else b"")
                (out/"qemu.stdout").write_bytes(stdout if 'stdout' in locals() else b"")
                if ctrl:
                    (out/"qmp.json").write_text(json.dumps(ctrl.records,sort_keys=True,indent=2)+"\n")
                    ctrl.close()
                if debug:
                    (out/"gdb.json").write_text(json.dumps(debug.records,sort_keys=True,indent=2)+"\n")
                    debug.close()
            plugin_evidence=parse_plugin(stderr.decode("utf-8","replace"),target)
        qemu_exe=shutil.which("qemu-system-aarch64")
        must(qemu_exe is not None,"native QEMU executable missing")
        result={"schema":SCHEMA,
                "scope":"same-ELF-public-arm64-full-system-QEMU-TCG-static-dynamic-correlation",
                "elf_sha256":sha(elf.read_bytes()),
                "plugin_sha256":sha(plugin.read_bytes()),
                "qemu_binary_sha256":sha(Path(qemu_exe).resolve().read_bytes()),
                "ghidra_export_sha256":sha(ghidra_file.read_bytes()),
                "static_target_pc":target,"nm_symbol_size":size,
                "ghidra_target_pc":gh["static_target"],
                "gdb_breakpoint_pc":pc,
                "plugin_target_pc":plugin_evidence["target_pc"],
                "plugin_executed_insns":plugin_evidence["executed_target_insns"],
                "qmp_marker_before":sha(before.read_bytes()),
                "qmp_marker_after":sha(after.read_bytes()),
                "vm_retired_cleanly":vm.returncode==0,
                "producer_vantages":["elf-nm","ghidra-headless","qemu-gdb-remote",
                                     "qemu-tcg-plugin","qmp-physical-ram","host-process"]}
        checked_receipt(result)
        (out/"receipt.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print("VP_GH2_NATIVE_SAME_ELF_GHIDRA_TCG_GDB_QMP:PASS")
        print(json.dumps({"target":hex(target),"sha256":result["elf_sha256"],
                          "executions":result["plugin_executed_insns"],
                          "qmp_marker":EXPECTED_MARKER.hex()},sort_keys=True))
    except Exception as exc:
        (out/"first-failure.json").write_text(json.dumps({
            "status":"NOT_ACCEPTED","kind":type(exc).__name__,
            "detail":str(exc)[:1600]},sort_keys=True,indent=2)+"\n")
        raise

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("selftest","native"))
    p.add_argument("--out",type=Path,default=Path("out/quest3-vpgh2"))
    p.add_argument("--ghidra-home",type=Path)
    args=p.parse_args()
    if args.mode=="selftest":
        selftest()
    else:
        must(args.ghidra_home is not None,"ghidra home required")
        native(args.out,args.ghidra_home.resolve())
