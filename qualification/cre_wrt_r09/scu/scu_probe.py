#!/usr/bin/env python3
"""Runtime witness of QEMU Cortex-A9 SCU MMIO using paused guest GDB physical memory.

This exercises actual QEMU vexpress-a9's existing a9-scu device, not a
Marvell/Linksys board. All GDB commands are generated behind a narrow
address/operation allowlist. No guest firmware or host hardware is used.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

ROOT=Path(os.getenv("CRE_A9SCU_EVIDENCE","/tmp/cre-wrt-r09-scu"))
ROOT.mkdir(parents=True,exist_ok=True)
SCU=0x1e000000
CONFIG=SCU+4
ALLOW_READ={SCU,CONFIG}
ALLOW_WRITE={SCU}
report={"schema":"cre-qemu-a9scu-donor-r09-v1",
        "claim_ceiling":"REAL_QEMU_VEXPRESS_CORTEX_A9_SCU_MMIO_ONLY",
        "target_board_emulated":False,"target_firmware_executed":False,
        "native_cre_runtime_connected":False,"physical_device_access":False,
        "permissions":{"gdb_host":"127.0.0.1","qemu_guest_cpu":"start_paused",
                       "read_registers":[hex(x) for x in sorted(ALLOW_READ)],
                       "write_registers":[hex(x) for x in sorted(ALLOW_WRITE)],
                       "unknown_mmio":"DENY_BEFORE_GDB"},
        "operations":[],"verdict":"NOT_RUN"}

class RSP:
    def __init__(self,conn):
        self.conn=conn
    def readbyte(self):
        x=self.conn.recv(1)
        if not x:
            raise EOFError("QEMU GDB stub closed")
        return x
    def command(self,payload):
        data=payload.encode("ascii")
        self.conn.sendall(b"$"+data+b"#"+format(sum(data)&255,"02x").encode())
        while True:
            k=self.readbyte()
            if k==b"+":break
            if k==b"-":raise RuntimeError("GDB packet rejected")
        while self.readbyte()!=b"$":
            pass
        body=bytearray()
        while True:
            byte=self.readbyte()
            if byte==b"#":break
            body.extend(byte)
        check=self.readbyte()+self.readbyte()
        expected=format(sum(body)&255,"02x").encode()
        if check.lower()!=expected:
            raise ValueError("QEMU GDB reply checksum mismatch")
        self.conn.sendall(b"+")
        return body.decode("ascii")
    def read(self,address):
        if address not in ALLOW_READ:
            report["operations"].append({"operation":"read","address":hex(address),
                                          "denied":True,"sent_to_qemu":False})
            raise PermissionError("non-allowlisted SCU read")
        resp=self.command(f"m{address:x},4")
        if len(resp)!=8:
            raise RuntimeError(f"SCU memory read returned {resp!r}")
        value=int.from_bytes(bytes.fromhex(resp),"little")
        report["operations"].append({"operation":"read","address":hex(address),
                                      "value":value,"denied":False,"sent_to_qemu":True})
        return value
    def write(self,address,value):
        if address not in ALLOW_WRITE or value not in (0,1):
            report["operations"].append({"operation":"write","address":hex(address),
                                          "value":value,"denied":True,"sent_to_qemu":False})
            raise PermissionError("non-allowlisted SCU write")
        content=value.to_bytes(4,"little").hex()
        resp=self.command(f"M{address:x},4:{content}")
        if resp!="OK":
            raise RuntimeError("QEMU GDB MMIO write failed: "+resp)
        report["operations"].append({"operation":"write","address":hex(address),
                                      "value":value,"denied":False,"sent_to_qemu":True})

def denied(fn):
    try:fn()
    except PermissionError:return True
    return False

proc=None
try:
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1",0))
        port=probe.getsockname()[1]
    argv=["qemu-system-arm","-M","vexpress-a9,audiodev=noaudio","-audiodev","none,id=noaudio","-cpu","cortex-a9",
          "-smp","2","-m","256","-nodefaults","-display","none",
          "-monitor","none","-serial","null","-nic","none","-S",
          "-gdb",f"tcp:127.0.0.1:{port}"]
    report["qemu_args"]=argv[1:-1]+["tcp:127.0.0.1:<ephemeral>"]
    report["qemu_version"]=subprocess.check_output(
        ["qemu-system-arm","--version"],text=True,timeout=10).splitlines()[0]
    with (ROOT/"qemu-stderr.txt").open("w") as stderr:
        proc=subprocess.Popen(argv,stdout=subprocess.DEVNULL,stderr=stderr)
        deadline=time.monotonic()+13
        while True:
            if proc.poll() is not None:raise RuntimeError("QEMU terminated before GDB connected")
            try:
                conn=socket.create_connection(("127.0.0.1",port),timeout=1)
                break
            except OSError:
                if time.monotonic()>deadline:raise TimeoutError("GDB loopback listener absent")
                time.sleep(.1)
        with conn:
            conn.settimeout(12)
            rsp=RSP(conn)
            mode=rsp.command("Qqemu.PhyMemMode:1")
            report["gdb_physical_mode_response"]=mode
            if mode!="OK":
                raise RuntimeError("QEMU rejected physical-memory debug mode")
            ctrl_before=rsp.read(SCU)
            cfg=rsp.read(CONFIG)
            if cfg!=0x31:
                raise AssertionError(f"wrong Cortex-A9 SCU two-core config {cfg:#x}")
            if ctrl_before!=0:
                raise AssertionError(f"unexpected SCU reset control {ctrl_before:#x}")
            # CRE admission is enforced before any RSP command:
            if not denied(lambda:rsp.write(CONFIG,0xFFFFFFFF)):
                raise AssertionError("write to read-only SCU config permitted")
            if not denied(lambda:rsp.write(SCU,0x80000000)):
                raise AssertionError("unexpected SCU control value permitted")
            if not denied(lambda:rsp.read(SCU+0x80)):
                raise AssertionError("unapproved MMIO read permitted")
            rsp.write(SCU,1)
            ctrl_enabled=rsp.read(SCU)
            rsp.write(SCU,0)
            ctrl_restored=rsp.read(SCU)
            config_after=rsp.read(CONFIG)
            report["observed"]={"control_reset":ctrl_before,"configuration":cfg,
                                "control_after_enable":ctrl_enabled,
                                "control_after_restore":ctrl_restored,
                                "configuration_after":config_after,
                                "cpu_count":2,
                                "denials_before_qemu":3}
            if (ctrl_enabled,ctrl_restored,config_after)!=(1,0,cfg):
                raise AssertionError("SCU control readback/config invariant failed")
    report["verdict"]="PASS_REAL_QEMU_A9SCU_MMIO_DONOR_ONLY"
except Exception as exc:
    report["verdict"]="BLOCKED_OR_FAILED"
    report["error"]={"type":type(exc).__name__,"detail":str(exc)[:450]}
finally:
    if proc and proc.poll() is None:
        proc.terminate()
        try:proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill();proc.wait(timeout=5)
    (ROOT/"scu-receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":report["verdict"],"observed":report.get("observed"),"error":report.get("error")}))
sys.exit(0 if report["verdict"]=="PASS_REAL_QEMU_A9SCU_MMIO_DONOR_ONLY" else 1)
