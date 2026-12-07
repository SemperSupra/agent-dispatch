#!/usr/bin/env python3
"""Read-only partition geometry and synthetic inactive-slot placement checks.

Uses source facts from public Rango DTS, never a physical MTD interface.
No boot environment changes, actual images, or device writes.
"""
import hashlib
import json
from pathlib import Path
import sys
HERE=Path(__file__).parent
OUT=Path("out-rango-layout")
OUT.mkdir(exist_ok=True)
report={"schema":"rdte.rango.offline-layout/1","claim_ceiling":"SOURCE_PARTITION_GEOMETRY_AND_SYNTHETIC_PLACEMENT_ONLY","actual_image_built":False,"physical_device_accessed":False,"device_write":False,"boot_environment_changed":False,"firmware_replaced":False,"cases":[],"verdict":"NOT_RUN"}

def main():
    raw=(HERE/"source_facts.json").read_bytes()
    facts=json.loads(raw)["board"]
    assert facts["blob"]=="4ab45f294de2280f468249eac267cd9f27ba9190"
    rows=facts["partitions"]
    by={p["label"]:p for p in rows}
    assert len(rows)==len(by)==11
    expected={"u-boot","u_env","s_env","devinfo","sysdiag","kernel1","kernel2","rootfs1","rootfs2","syscfg","unused_area"}
    assert set(by)==expected
    def interval(name):
        p=by[name]
        return p["start"],p["start"]+p["size"]
    def contains(outer,inner):
        return outer[0]<=inner[0]<inner[1]<=outer[1]
    # Source defines rootfs aliases inside the corresponding whole firmware slots.
    # Treat those as intentional nested views, not independent writable partitions.
    a,b=interval("kernel1"),interval("kernel2")
    assert a[1]==b[0] and b[1]==interval("syscfg")[0]
    assert contains(a,interval("rootfs1")) and contains(b,interval("rootfs2"))
    assert interval("rootfs1")[1]==a[1] and interval("rootfs2")[1]==b[1]
    assert by["kernel1"]["size"]==by["kernel2"]["size"]
    protected=expected-{"kernel1","kernel2","rootfs1","rootfs2"}
    assert {p["label"] for p in rows if p["source_read_only"]}=={"u-boot","devinfo","sysdiag"}
    # Preserve all non-slot partitions even if upstream does not mark them read-only.
    assert all(not (a[0]<interval(n)[1] and interval(n)[0]<b[1]) for n in protected)
    mismatch=[p["label"] for p in rows if int(p["node"],16)!=p["start"]]
    report["source_manifest_sha256"]=hashlib.sha256(raw).hexdigest()
    report["source_partition_count"]=len(rows)
    report["intentional_nested_views"]=2
    report["node_reg_disagreement_labels"]=mismatch
    report["all_non_slot_partitions_protected_by_fixture"]=True
    report["source_geometry_checked"]=True

    def admissible(active,target,offset,length):
        # Pure calculation only; no actual images, writes, or boot selection.
        if active not in (1,2) or target not in (1,2):
            return False
        if active==target or offset<0 or length<=0:
            return False
        return offset+length<=by["kernel"+str(target)]["size"]

    for active,target,off,n,expect in (
        (1,2,0,4096,True),(2,1,0,4096,True),
        (1,2,4096,4096,True),(2,1,4096,4096,True),
        (1,2,by["kernel2"]["size"]-1,1,True),
        (2,1,0,by["kernel1"]["size"],True),
        (1,1,0,4096,False),(2,2,0,4096,False),
        (0,1,0,4096,False),(1,3,0,4096,False),
        (1,2,-1,4096,False),(1,2,0,0,False),
        (2,1,by["kernel1"]["size"],1,False),
        (1,2,0,by["kernel2"]["size"]+1,False),
        (1,2,2**64,4096,False)):
        observed=admissible(active,target,off,n)
        assert observed==expect
        report["cases"].append({"active":active,"target":target,"accepted":observed})
    assert len(report["cases"])==15
    report["verdict"]="PASS_RANGO_SOURCE_GEOMETRY_SYNTHETIC_PLACEMENT"
try: main()
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
