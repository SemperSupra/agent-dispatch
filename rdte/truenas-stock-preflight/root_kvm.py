#!/usr/bin/env python3
"""Read-only KVM capability gate under root on a disposable public runner.
No chmod, group modification, VM launch, downloaded ISO or user state.
"""
import fcntl
import json
import os
from pathlib import Path
out=Path(__file__).parent/"results";out.mkdir(exist_ok=True)
report={"schema":"public.truenas-stock-kvm-open-v1",
        "actor":"ephemeral free public Ubuntu GitHub runner",
        "root_process":os.geteuid()==0,
        "host_policy_changes":False,"guest_started":False,
        "private_data":False,"result":"BLOCKED"}
try:
    if os.geteuid()!=0:raise PermissionError("fixture requires standard hosted sudo")
    fd=os.open("/dev/kvm",os.O_RDWR|os.O_CLOEXEC)
    try:
        version=fcntl.ioctl(fd,0xAE00,0) # KVM_GET_API_VERSION
        report["kvm_api_version"]=int(version)
        report["root_kvm_open"]=True
        report["result"]="READY_FOR_REVIEWED_STOCK_GUEST" if version==12 else "BLOCKED_UNEXPECTED_API"
    finally:os.close(fd)
except Exception as exc:
    report["root_kvm_open"]=False
    report["failure_type"]=type(exc).__name__
finally:
    (out/"root-kvm.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"result":report["result"],"root_kvm_open":report["root_kvm_open"],
                     "guest_started":False,"policy_changed":False}))
