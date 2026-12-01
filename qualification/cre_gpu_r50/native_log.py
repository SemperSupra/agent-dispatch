#!/usr/bin/env python3
"""Exact previously qualified guest with existing native model debug logging.
No guest access beyond original qualified diagnostic harness. No new MMIO.
"""
import os,pathlib
root=pathlib.Path(os.environ["GITHUB_WORKSPACE"])
t=pathlib.Path(os.environ["RUNNER_TEMP"])/"r37"
e=t/"evidence"
p=root/"qualification/cre_gpu_r37/probe.py"
s=p.read_text()
def replace_once(a,b):
    global s
    assert s.count(a)==1,a
    s=s.replace(a,b)
replace_once('(.2,.6,1.4,3.0,5.0,8.0,10.0,20.0,20.0) if mode=="full"','(.2,.6,1.4,3.0,5.0,8.0,10.0,20.0,20.0,30.0,30.0,30.0) if mode=="full"')
replace_once("8f1feefefddb8e1f88de83543141e2c5bba836d84a545afbf1046ed56bd262e3","f33518076d631a8170640a6c0d746ffb01ea5405977cccd83d19eadfcab1adbe")
replace_once("cre.gpu.r37.native-tfa-linux-staged-initramfs/1","cre.gpu.r50.native-i2c-logging/1")
injection = '''s=donor.read_text()
def _log_change(a,b):
    global s
    assert s.count(a)==1,a
    s=s.replace(a,b)
_log_change('    cmd+=["-bootloader",str(bp),"-qmp",f"unix:{sock},server=on,wait=off"]','    cmd+=["-bootloader",str(bp),"-qmp",f"unix:{sock},server=on,wait=off","-d","guest_errors","-D",str(e/f"{mode}-qemu-debug.log")]')
_log_change('def run(a,mode,e):','def run(a,mode,e):\\n    import resource')
_log_change('start_new_session=True)','start_new_session=True,preexec_fn=lambda:resource.setrlimit(resource.RLIMIT_FSIZE,(32*1024*1024,32*1024*1024)))')
'''
replace_once("s=donor.read_text()\n",injection)
(e/"logging-wrapper.py").write_text(s)
exec(compile(s,str(p),"exec"),{"__name__":"r50_derived"})
