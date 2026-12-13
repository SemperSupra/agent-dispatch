#!/usr/bin/env python3
"""Public, read-only TrueNAS stock-appliance qualification preflight.
No private host metadata, no NAS API credentials, no VM image installation.
"""
import json
import os
from pathlib import Path
import platform
import ssl
import urllib.error
import urllib.request
import shutil
import subprocess
import time

ISO_URL="https://download.truenas.com/TrueNAS-SCALE-Goldeye/25.10.8/TrueNAS-SCALE-25.10.8.iso"
SUM_URL=ISO_URL+".sha256"
EXPECTED_SHA256="af5c8cea73d6258429aa0cad4b1a30732bd85db36b1ce9ce14a55be8f419d7bc"
output=Path(__file__).parent/"results"
output.mkdir(exist_ok=True)
checks=[]
report={
    "schema":"public.truenas-stock-appliance-preflight/v1",
    "target_release":"25.10.8",
    "target":"unmodified disposable TrueNAS ISO",
    "runner_type":"standard public Ubuntu GitHub-hosted",
    "no_private_product_or_secrets":True,
    "no_guest_boot_attempted":True,
    "no_iso_downloaded":True,
    "expected_iso_sha256":EXPECTED_SHA256,
    "checks":checks,
    "result":"INCOMPLETE",
    "capability":"UNDETERMINED",
}
def observe(name,ok,detail=None):
    item={"check":name,"result":"PASS" if ok else "BLOCKED"}
    if detail is not None:item["detail"]=detail
    checks.append(item)
    return ok
def fetch(url,head=False):
    request=urllib.request.Request(url,method="HEAD" if head else "GET",
        headers={"User-Agent":"public-stock-truenas-qualification/1"})
    with urllib.request.urlopen(request,timeout=25,context=ssl.create_default_context()) as result:
        if head:return result.status,dict(result.headers),b""
        b=result.read(256)
        return result.status,dict(result.headers),b
def memory_bytes():
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1])*1024
    return 0
def gib(n):return round(n/(1024**3),2)
try:
    observe("x86_64 virtual machine host",platform.machine() in ("x86_64","AMD64"),
            platform.machine())
    available=memory_bytes()
    report["available_ram_gib"]=gib(available)
    observe("RAM for 8GiB TrueNAS guest plus host",available>=10*(1024**3),
            f"{gib(available)}GiB available")
    disk=shutil.disk_usage("/").free
    report["free_disk_gib"]=gib(disk)
    observe("free ephemeral disk for verified ISO and sparse guest fixture",disk>=8*(1024**3),
            f"{gib(disk)}GiB free")
    device=Path("/dev/kvm")
    exists=device.is_char_device()
    observe("Linux /dev/kvm device",exists)
    can_open=False
    if exists:
        try:
            fd=os.open(str(device),os.O_RDWR|os.O_CLOEXEC)
            os.close(fd)
            can_open=True
        except OSError:
            pass
    observe("unprivileged runner can open /dev/kvm",can_open)
    cpu_flags=Path("/proc/cpuinfo").read_text()
    observe("CPU virtualization flags available"," vmx " in " "+cpu_flags or " svm " in " "+cpu_flags)
    qemu=shutil.which("qemu-system-x86_64")
    report["qemu_preinstalled"]=bool(qemu)
    observe("QEMU system emulator preinstalled",bool(qemu))
    try:
        status,headers,small=fetch(SUM_URL)
        digest=small.decode("ascii","replace").strip().split()[0]
        valid=status==200 and digest.lower()==EXPECTED_SHA256
        observe("official ISO checksum matches pinned release digest",valid,
                "matched" if valid else "missing/mismatched official checksum")
    except Exception as exc:
        observe("official ISO checksum matches pinned release digest",False,
                type(exc).__name__)
    try:
        status,headers,_=fetch(ISO_URL,head=True)
        content=headers.get("Content-Length","")
        content_type=headers.get("Content-Type","")
        report["iso_http_status"]=status
        report["iso_content_length_bytes"]=int(content) if content.isdigit() else None
        report["iso_content_type"]=content_type.split(";")[0]
        observe("official TrueNAS ISO HTTPS download endpoint accessible",status==200,
                "200 OK" if status==200 else "unavailable")
    except Exception as exc:
        observe("official TrueNAS ISO HTTPS download endpoint accessible",False,
                type(exc).__name__)
    # QEMU binary can be installed in a subsequent gated workcell; only KVM
    # and resources govern whether we recommend full stock appliance execution.
    prereq=["x86_64 virtual machine host","RAM for 8GiB TrueNAS guest plus host",
            "free ephemeral disk for verified ISO and sparse guest fixture",
            "Linux /dev/kvm device","unprivileged runner can open /dev/kvm",
            "CPU virtualization flags available",
            "official ISO checksum matches pinned release digest",
            "official TrueNAS ISO HTTPS download endpoint accessible"]
    conditions={c["check"]:c["result"]=="PASS" for c in checks}
    ready=all(conditions.get(k,False) for k in prereq)
    report["capability"]="READY_FOR_SEPARATE_ISOLATED_GUEST_BOOT" if ready else "BLOCKED_ON_THIS_RUNNER"
    report["result"]="PASS" # A truthful admission assessment, NOT boot/install success.
    report["no_guest_boot_attempted"]=True
finally:
    report["cleanup"]="no mutable fixtures created"
    (output/"preflight.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"result":report["result"],"capability":report["capability"],
                      "checks_passed":sum(x["result"]=="PASS" for x in checks),
                      "checks_total":len(checks),"guest_booted":False,
                      "iso_downloaded":False,"no_real_hosts_touched":True}))
