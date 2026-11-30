#!/usr/bin/env python3
"""Read-only, fail-closed Nano L4T R32 GPT APP geometry and preservation proof.

NVIDIA documents a Nano GPT APP/rootfs as partition #1 plus small boot-stage
partitions (TBC/RP1/EBT/WB0/BPF/TOS/LNX/DTB/EKS etc). Do not assume one MBR
partition, use number/size alone, or infer physical carrier compatibility.

This module never mounts, flashes, formats or accesses raw block devices.
Only original regular disk image FILES are accepted by the caller.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess

APP_TYPE="0FC63DAF-8483-4772-8E79-3D69D8477DE4"
BOOT_LABELS=frozenset(("TBC","RP1","EBT","WB0","BPF","TOS","LNX","DTB","EKS","BMP","RP4","BPF-DTB"))
SECTOR=512
EXT4_MAGIC=bytes.fromhex("53ef")

def app_geometry(path):
    path=Path(path)
    if not path.is_file() or path.is_symlink() or str(path).startswith("/dev/"):
        raise ValueError("Only a local regular raw image file, never /dev/*")
    p=subprocess.run(["sfdisk","--json",str(path)],stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE,text=True,timeout=20)
    if p.returncode:
        raise ValueError("Unverifiable GPT partition table")
    try:
        table=json.loads(p.stdout)["partitiontable"]
        partitions=table["partitions"]
        units=int(table.get("sectorsize",SECTOR))
    except (ValueError,TypeError,KeyError,json.JSONDecodeError):
        raise ValueError("Unsupported or damaged partition table JSON")
    if (table.get("label")!="gpt" or units!=SECTOR or
        not isinstance(partitions,list) or not 2<=len(partitions)<=64):
        raise ValueError("Not a multi-partition, standard-512B-sector Nano GPT")
    regions=[]
    app=[]
    labels=[]
    for i,part in enumerate(partitions):
        if not isinstance(part,dict):
            raise ValueError("Malformed GPT partition entry")
        label=part.get("name")
        if not isinstance(label,str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,32}",label):
            raise ValueError("No exact safe GPT partition label")
        try:
            start=int(part["start"])
            count=int(part["size"])
        except (ValueError,KeyError,TypeError):
            raise ValueError("Unverifiable GPT partition address/size")
        if (start<2048 or count<64 or (start+count)*SECTOR>path.stat().st_size
            or len(str(part.get("node","")))>256):
            raise ValueError("Out-of-range or small GPT partition")
        region=(start*SECTOR,(start+count)*SECTOR,label)
        regions.append(region)
        labels.append(label)
        if label=="APP":
            app.append((i,region,part))
        else:
            if count*SECTOR>32*1024*1024:
                raise ValueError("Unrecognized oversized non-APP boot/storage partition")
    if len(app)!=1 or app[0][0]!=0 or labels[0]!="APP":
        raise ValueError("Require one APP partition in GPT slot 1")
    if len(BOOT_LABELS.intersection(labels))<2:
        raise ValueError("Expected at least two source-known Nano boot partitions")
    for left,right in zip(sorted(regions),sorted(regions)[1:]):
        if left[1]>right[0]:
            raise ValueError("Overlapping APP or boot-stage GPT partitions")
    _,(offset,end,_),entry=app[0]
    if (offset<16*1024*1024 or end-offset<32*1024*1024 or
        str(entry.get("type","")).upper()!=APP_TYPE):
        raise ValueError("Unrecognized Nano GPT APP type, position or extent")
    with path.open("rb") as f:
        f.seek(offset+1024+56)
        magic=f.read(2)
    if magic!=EXT4_MAGIC:
        raise ValueError("APP is not confirmed ext4 by on-image superblock")
    # We deliberately avoid asserting a hardware carrier revision; this is a
    # filesystem and table source check, not authenticated BootROM state.
    return {"start_bytes":offset,"length_bytes":end-offset,
            "partition_number":1,"partition_label":"APP",
            "partition_type_guid":APP_TYPE,
            "boot_labels":sorted(x for x in labels if x!="APP"),
            "partition_count":len(regions),
            "physical_jetson_rev":"UNKNOWN",
            "stock_qspi_compatibility":"NOT_TESTED",
            "actual_nvidia_stock_image_tested":False}

def protected_regions_hash(path,app):
    """Hash *all* original raw disk bytes OUTSIDE writable APP interval.

    Covers GPT headers, every firmware/boot partition, leading gaps and
    backup GPT; no list of names is trusted as proof of preservation.
    Stream bounded blocks, not giant in-memory vendor image.
    """
    path=Path(path)
    start=app["start_bytes"];end=start+app["length_bytes"]
    if start<SECTOR or end>=path.stat().st_size:
        raise ValueError("Unbounded protected region")
    h=hashlib.sha256()
    with path.open("rb") as f:
        remaining=start
        while remaining:
            b=f.read(min(4*1024*1024,remaining))
            if not b:raise ValueError("Short protected pre-APP region")
            h.update(b);remaining-=len(b)
        f.seek(end)
        while True:
            b=f.read(4*1024*1024)
            if not b:break
            h.update(b)
    return h.hexdigest()
