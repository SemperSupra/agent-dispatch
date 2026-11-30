#!/usr/bin/env python3
"""Observe real patched QEMU A9MPCore MMIO at WRT Rango physical SCU base.

The patched QEMU vexpress-a9 machine is a DONOR ONLY; successful readback is
not proof of Marvell MPIC or whole Linksys board compatibility.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

ROOT=Path(os.environ.get("CRE_A9_RELOCATION_EVIDENCE","/tmp/cre-r11-relocate"))
ROOT.mkdir(parents=True,exist_ok=True)
QEMU=os.environ.get("CRE_RELOCATED_QEMU","")
SCU=0xf100c000
LEGACY=0x1e000000
OBS={"schema":"cre-r11-relocated-qemu-a9mpcore-mmio-v1",
     "target":"QEMU patched vexpress-a9 on public runner",
     "claim_ceiling":"REAL_RELOCATED_QEMU_A9_SCU_MMIO_ONLY",
     "wrt_armada_board_emulated":False,"real_wrt_firmware_boot":False,
     "firmware_radio_executed":False,"physical_device_access":False,
     "operations":[],"verdict":"NOT_RUN"}

class RSP:
    def __init__(self,sock):self.sock=sock
    def one(self):
        c=self.sock.recv(1)
        if not c:raise EOFError("QEMU RSP closed")
        return c
    def command(self,payload):
        raw=payload.encode("ascii")
        self.sock.sendall(b"$"+raw+b"#"+format(sum(raw)&255,"02x").encode())
        for _ in range(20):
            ch=self.one()
            if ch==b"+":break
            if ch==b"-":raise ValueError("RSP negative packet ack")
        else:raise TimeoutError("RSP ack absent")
        for _ in range(50):
            if self.one()==b"$":break
        else:raise TimeoutError("RSP packet boundary absent")
        data=bytearray()
        for _ in range(2048):
            ch=self.one()
            if ch==b"#":break
            data.extend(ch)
        else:raise ValueError("RSP oversized result")
        checksum=self.one()+self.one()
        if checksum.lower()!=format(sum(data)&255,"02x").encode():
            raise ValueError("bad RSP result checksum")
        self.sock.sendall(b"+")
        return data.decode("ascii")
    def read(self,addr):
        if addr not in (SCU,SCU+4,LEGACY+4):
            OBS["operations"].append({"op":"read","addr":hex(addr),"denied":True})
            raise PermissionError("unadmitted physical MMIO")
        r=self.command(f"m{addr:x},4")
        value=int.from_bytes(bytes.fromhex(r),"little") if len(r)==8 else None
        OBS["operations"].append({"op":"read","addr":hex(addr),"value":value,"raw":r})
        return value
    def write(self,addr,value):
        if addr!=SCU or value not in (0,1):
            OBS["operations"].append({"op":"write","addr":hex(addr),"value":value,"denied":True})
            raise PermissionError("unadmitted physical MMIO write")
        r=self.command(f"M{addr:x},4:{value.to_bytes(4,'little').hex()}")
        OBS["operations"].append({"op":"write","addr":hex(addr),"value":value,"rsp":r})
        if r!="OK":raise RuntimeError("QEMU did not accept SCU control write")

def main():
    if not QEMU or not Path(QEMU).is_file():raise RuntimeError("missing compiled relocated QEMU")
    OBS["qemu_version"]=subprocess.check_output([QEMU,"--version"],text=True,timeout=8).splitlines()[0]
    OBS["qemu_binary_sha256"]=hashlib.sha256(Path(QEMU).read_bytes()).hexdigest()
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1",0));port=probe.getsockname()[1]
    cmd=[QEMU,"-M","vexpress-a9,audiodev=noaudio","-audiodev","none,id=noaudio",
         "-cpu","cortex-a9","-smp","2","-m","256",
         "-nodefaults","-display","none","-monitor","none",
         "-serial","null","-nic","none","-S","-gdb",f"tcp:127.0.0.1:{port}"]
    OBS["qemu_argv"]=" ".join(cmd[1:-1]+["tcp:127.0.0.1:<ephemeral>"])
    proc=None
    try:
        with (ROOT/"qemu-stderr.log").open("w") as err:
            proc=subprocess.Popen(cmd,stdout=subprocess.DEVNULL,stderr=err)
            until=time.monotonic()+15
            while True:
                if proc.poll() is not None:raise RuntimeError(f"QEMU failed to start, rc {proc.returncode}")
                try:
                    sock=socket.create_connection(("127.0.0.1",port),timeout=1)
                    break
                except OSError:
                    if time.monotonic()>until:raise TimeoutError("GDB loopback connection timeout")
                    time.sleep(.1)
            with sock:
                sock.settimeout(10)
                g=RSP(sock)
                if g.command("Qqemu.PhyMemMode:1")!="OK":
                    raise RuntimeError("QEMU physical memory debug not acknowledged")
                ctrl0=g.read(SCU)
                config=g.read(SCU+4)
                legacy=g.read(LEGACY+4)
                if ctrl0!=0 or config!=0x31:
                    raise AssertionError(f"new target SCU base readback mismatch {ctrl0} {config}")
                # Old SCU region must not still expose the two-core configuration.
                if legacy==0x31:
                    raise AssertionError("old SCU mapping unexpectedly still active")
                denied=False
                try:g.write(SCU+4,0xFFFFFFFF)
                except PermissionError:denied=True
                if not denied:raise AssertionError("SCU config write unexpectedly permitted")
                g.write(SCU,1)
                enabled=g.read(SCU)
                g.write(SCU,0)
                restored=g.read(SCU)
                OBS["observed"]={"control_reset":ctrl0,"config_two_cpu":config,
                                 "legacy_base_config":legacy,
                                 "control_enabled":enabled,"control_restored":restored,
                                 "denied_config_write":denied}
                if enabled!=1 or restored!=0:
                    raise AssertionError("relocated SCU control write/readback not stable")
        OBS["verdict"]="PASS_REAL_RELOCATED_A9_SCU_MMIO_ONLY"
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=5)
try:main()
except Exception as ex:
    OBS["verdict"]="BLOCKED_OR_FAILED"
    OBS["error"]={"type":type(ex).__name__,"detail":str(ex)[:450]}
(ROOT/"relocated-scu-receipt.json").write_text(json.dumps(OBS,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":OBS["verdict"],"observed":OBS.get("observed"),"error":OBS.get("error")}))
sys.exit(0 if OBS["verdict"]=="PASS_REAL_RELOCATED_A9_SCU_MMIO_ONLY" else 1)
