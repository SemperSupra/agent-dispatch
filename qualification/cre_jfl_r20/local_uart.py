#!/usr/bin/env python3
"""JFL R20 local READ-ONLY, bounded Jetson UART host sensor.

Explicit local connected USB-UART path, no serial writes, termios changes,
network, bootloader env, flash/fuse or power controls. UART text is untrusted
target output and CAN be forged. Only independently admitted serial/host HIL
with board/model and recovery may certify actual boot. Raw UART stays PRIVATE.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import stat
import sys
import time

SCHEMA="cre.jfl.nano-readonly-uart-host-observation/1"
EVENTS=[
 ("u_boot_banner",re.compile(rb"U-Boot[ \t]+20[0-9]{2}\.[0-9]+")),
 ("t210_soc_claim",re.compile(rb"(?:SoC:|Tegra)[ \t]*tegra210",re.I)),
 ("nvidia_board_claim",re.compile(rb"(?:Model:|Board:)[ \t]*NVIDIA Jetson Nano",re.I)),
 ("linux_kernel_banner",re.compile(rb"Linux version [2-9]\.[0-9]+")),
 ("source_controlled_pid1_claim",re.compile(rb"JFL source-controlled PID1")),
 ("disk_root_pid1_claim",re.compile(rb"JFL_R20_DISK_ROOT_PID1")),
 ("login_prompt",re.compile(rb"(?:^|[\r\n])[^ \r\n]{1,60} login:",re.I)),
 ("kernel_panic",re.compile(rb"Kernel panic",re.I)),
]
MAX_CAPTURE=1048576

def choose_device(path,mode):
    if mode=="physical":
        # Only a caller-selected stable USB-UART by-id symlink; never use a
        # broad /dev/tty* scan, cloud device enumeration or auto-pick.
        if not str(path).startswith("/dev/serial/by-id/"):
            raise ValueError("physical sensor requires /dev/serial/by-id/ owner-selected USB UART")
        if not path.is_symlink():
            raise ValueError("physical stable by-id USB-UART symlink missing")
        resolved=path.resolve()
        if not re.fullmatch(r"/dev/tty(?:USB|ACM)[0-9]+",str(resolved)):
            raise ValueError("unapproved physical USB serial endpoint")
    elif mode=="synthetic-pty":
        if not re.fullmatch(r"/dev/pts/[0-9]+",str(path)) or path.is_symlink():
            raise ValueError("synthetic host PTY must be exact /dev/pts/N")
        resolved=path
    else:
        raise ValueError("unknown serial admission grade")
    if not resolved.is_char_device():
        raise ValueError("device not a real local tty character endpoint")
    return resolved

def private_file(path,body):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"wb") as f:f.write(body)

def capture(device,seconds,max_bytes,out,mode):
    if not 1<=seconds<=180 or not 1<=max_bytes<=MAX_CAPTURE:
        raise ValueError("unbounded serial capture time or byte budget")
    if out.exists() or out.is_symlink():
        raise ValueError("won't overwrite existing local/private UART evidence directory")
    dev=choose_device(device,mode)
    out.mkdir(parents=True,mode=0o700,exist_ok=False)
    os.chmod(out,0o700)
    started=time.monotonic_ns()
    wall=time.time_ns()
    deadline=started+seconds*1000000000
    data=bytearray()
    samples=[]
    fd=os.open(dev,os.O_RDONLY|os.O_NONBLOCK|os.O_NOCTTY)
    trunc=False
    try:
        while time.monotonic_ns()<deadline:
            timeout=max(0,min(0.1,(deadline-time.monotonic_ns())/1e9))
            ready,_,_=select.select([fd],[],[],timeout)
            if not ready:continue
            try:block=os.read(fd,min(4096,max_bytes-len(data)+1))
            except (BlockingIOError,InterruptedError):
                continue
            except OSError:
                # A disconnected UART is not a successful retirement signal.
                break
            if not block:continue
            n=min(len(block),max_bytes-len(data))
            if n>0:
                data.extend(block[:n])
                samples.append({"host_monotonic_ns":time.monotonic_ns(),
                                "size":n,"cumulative_bytes":len(data)})
            if n<len(block) or len(data)>=max_bytes:
                trunc=True;break
    finally:
        os.close(fd)
    raw=bytes(data)
    detected=[]
    for name,pat in EVENTS:
        hits=[m.start() for m in pat.finditer(raw)]
        if hits:
            detected.append({"event":name,"occurrences":len(hits),
                             "first_byte_offset":hits[0],
                             "last_byte_offset":hits[-1],
                             "source":"UNTRUSTED_UART_GUEST_OUTPUT"})
    duration_ns=time.monotonic_ns()-started
    result={
      "schema":SCHEMA,"status":"OBSERVED_UNTRUSTED_UART_BYTES" if data else "NO_UART_BYTES_OBSERVED",
      "pass":bool(data) and not trunc,
      "mode":mode,
      "local_host_readonly_tty":True,"tty_written_or_termios_modified":False,
      "physical_hardware_admitted":False,
      "physical_jetson_boot_qualified":False,
      "signed_boot_chain_verified":False,
      "kernel_or_os_trust_verified":False,
      "recovery_or_rollback_verified":False,
      "remote_cre_vhe_runtime_connected":False,
      "device_uart_os_boot_certified":False,
      "ssh_pairing_verified_by_this_sensor":False,
      "raw_uart_bytes":len(raw),"raw_uart_sha256":hashlib.sha256(raw).hexdigest(),
      "sample_count":len(samples),"host_start_wall_ns":wall,
      "host_observed_monotonic_ns":started,
      "host_duration_ns":duration_ns,
      "clock_domain":"LOCAL_HOST_MONOTONIC_NOT_HARDWARE_CLOCK",
      "transport_byte_loss":"UNKNOWN",
      "truncated_or_over_budget":trunc,
      "events":detected,
      "samples":samples[:256],
      "source_of_event_truth":"HOST_READ_RAW_UART_WITH_UNTRUSTED_TARGET_CONTENT"
    }
    private_file(out/"raw-uart.bin",raw)
    private_file(out/"uart-observation.json",
                 (json.dumps(result,sort_keys=True,indent=2)+"\n").encode())
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--device",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--seconds",type=int,default=5)
    p.add_argument("--max-bytes",type=int,default=65536)
    p.add_argument("--mode",choices=("physical","synthetic-pty"),default="physical")
    args=p.parse_args()
    try:
        result=capture(args.device,args.seconds,args.max_bytes,args.out,args.mode)
        # No raw UART content or serial/device identifiers printed to stdout.
        print(json.dumps({key:result.get(key) for key in
            ("pass","mode","status","raw_uart_bytes","truncated_or_over_budget",
             "physical_jetson_boot_qualified","transport_byte_loss")},indent=2))
        return 0 if result["pass"] else 1
    except (OSError,ValueError) as exc:
        print("JFL_LOCAL_UART_REFUSED: "+str(exc)[:180],file=sys.stderr)
        return 2
if __name__=="__main__":
    sys.exit(main())
