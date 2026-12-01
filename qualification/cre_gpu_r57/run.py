#!/usr/bin/env python3
"""Reuse exact original native R37 harness; extend observation only."""
import os,pathlib
root=pathlib.Path(os.environ["GITHUB_WORKSPACE"])
t=pathlib.Path(os.environ["RUNNER_TEMP"])/"r37";e=t/"evidence"
p=root/"qualification/cre_gpu_r37/probe.py"
s=p.read_text()
def replace_once(a,b):
    global s
    assert s.count(a)==1,a
    s=s.replace(a,b)
replace_once('(.2,.6,1.4,3.0,5.0,8.0,10.0,20.0,20.0) if mode=="full"','(.2,.6,1.4,3.0,5.0,8.0,10.0,20.0,20.0,30.0,30.0,30.0,30.0,30.0,30.0) if mode=="full"')
replace_once("8f1feefefddb8e1f88de83543141e2c5bba836d84a545afbf1046ed56bd262e3","f33518076d631a8170640a6c0d746ffb01ea5405977cccd83d19eadfcab1adbe")
replace_once("41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e","bccaf9ab2b817e27d103b10a1321929b9d1d7416db1b0a2982d98113eef1d9a9")
replace_once("cre.gpu.r37.native-tfa-linux-staged-initramfs/1","cre.gpu.r57.extended-inet-frontier/1")
injection = '''s=donor.read_text()
def _log_change(a,b):
    global s
    assert s.count(a)==1,a
    s=s.replace(a,b)
_log_change('    cmd+=["-bootloader",str(bp),"-qmp",f"unix:{sock},server=on,wait=off"]','    cmd+=["-bootloader",str(bp),"-qmp",f"unix:{sock},server=on,wait=off","-d","guest_errors","-D",str(e/f"{mode}-qemu-debug.log")]')
_log_change('def run(a,mode,e):','def run(a,mode,e):\\n    import resource')
_log_change('start_new_session=True)','start_new_session=True,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024*1024,32*1024*1024)))')
_log_change('"uart_bytes":uart.stat().st_size if uart.exists() else 0})','"uart_bytes":uart.stat().st_size if uart.exists() else 0,"all_cpu_registers":qmp_command(stream,{"execute":"human-monitor-command","arguments":{"command-line":"info registers -a"}})[:65536] if mode=="full" and interval>=30 else None})')
'''
replace_once("s=donor.read_text()\n",injection)
(e/"logging-wrapper.py").write_text(s)
exec(compile(s,str(p),"exec"),{"__name__":"r57_derived"})
