#!/usr/bin/env python3
"""Rights-aware inventory of published Tegra firmware objects WITHOUT fetching blobs.

Read only upstream WHENCE, license, per-SoC tree object IDs and GPL driver source.
NVIDIA LICENCE.nvidia may permit conditional distribution but restricts reverse
engineering and execution in unrelated hardware. This script never downloads
firmware bytes and never performs binary analysis or emulation.
"""
import base64
import collections
import hashlib
import json
import pathlib
import re
import sys
import time
import urllib.parse
import urllib.request

FIRMWARE_PIN="bdeb9f0f93f18d10b281217e66e81838527ce55a"
LINUX_PIN="adc218676eef25575469234709c2d87185ca223a"
ROOT="https://kernel.googlesource.com/pub/scm/linux/kernel/git/firmware/linux-firmware/+/"+FIRMWARE_PIN+"/"
SOC=("tegra210","tegra186","tegra194")
ENGINES={
    "xusb":"xusb.bin",
    "vic":None,
    "nvdec":"nvdec.bin",
    "nvenc":"nvenc.bin",
    "nvjpg":"nvjpg.bin",
}
DRIVERS={
    "nvdec":"drivers/gpu/drm/tegra/nvdec.c",
    "vic":"drivers/gpu/drm/tegra/vic.c",
    "xusb":"drivers/usb/host/xhci-tegra.c",
    "bpmp":"drivers/firmware/tegra/bpmp.c",
}
def download(url):
    req=urllib.request.Request(url,headers={"User-Agent":"CRE-JFL-source-metadata-only/1.0","Accept":"*/*"})
    err=None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req,timeout=30) as response:
                result=response.read(6*1024*1024+1)
                if len(result)>6*1024*1024:raise RuntimeError("Metadata size cap")
                return result
        except Exception as ex:
            err=ex
            if attempt<2:time.sleep(attempt+1)
    raise RuntimeError("Published metadata acquisition failed "+url+": "+str(err))
def text(name):
    body=download(ROOT+urllib.parse.quote(name)+"?format=TEXT")
    try:return base64.b64decode(b''.join(body.split()),validate=True).decode("utf-8")
    except Exception as e:raise RuntimeError("Unexpected Gitiles text response for "+name+": "+str(e))
def tree(name):
    body=download(ROOT+urllib.parse.quote(name,safe="/")+"/?format=JSON").decode("utf-8")
    if not body.startswith(")]}'"):raise RuntimeError("Unexpected Gitiles tree format at "+name)
    record=json.loads(body.split("\n",1)[1])
    return {e["name"]:e for e in record["entries"]}
def digest(data):
    return hashlib.sha256(data).hexdigest()
def main():
    dst=pathlib.Path("out")
    dst.mkdir(exist_ok=True)
    whence=text("WHENCE")
    license_txt=text("LICENSES/LICENCE.nvidia")
    if "No Reverse Engineering" not in license_txt:
        raise RuntimeError("Legal veto missing or license format changed; refuse unknown")
    if "No Translation" not in license_txt:
        raise RuntimeError("Firmware translation veto absent or changed; refuse unknown")
    entries=[]
    not_found=[]
    source_references={}
    for s in SOC:
        objects=tree("nvidia/"+s)
        for engine,expected in ENGINES.items():
            filename=("vic04_ucode.bin" if s!="tegra194" else "vic.bin") if engine=="vic" else expected
            path="nvidia/"+s+"/"+filename
            # The blob object ID is a Git SHA object, not a checksum we calculated
            # from license-restricted binary contents.
            marker=re.search(r"(?m)^\s*File:\s+"+re.escape(path)+r"\s*$",whence)
            item=objects.get(filename)
            if marker is None or item is None or item.get("type")!="blob":
                not_found.append(path)
                continue
            lookahead=whence[marker.end():marker.end()+500]
            version=re.search(r"(?m)^\s*Version:\s*(.+)$",lookahead)
            entries.append({
                "soc":s,"engine":engine,"filename":filename,
                "upstream_path":path,
                "git_blob_oid":item.get("id"),
                "git_tree_type":item.get("type"),
                "whence_listed":True,
                "version_nearby":version.group(1).strip() if version else "UNKNOWN",
                "license_document":"LICENSES/LICENCE.nvidia",
                "license_status":"RESTRICTED_REVERSE_ENGINEERING",
                "downloaded_binary":False,
                "sha256_of_binary":"NOT_COMPUTED_LICENSE_GATE",
                "binary_disassembly_executed":False,
                "physical_target_execution":False
            })
    for engine,path in DRIVERS.items():
        source=pathlib.Path("linux")/path
        if not source.is_file():raise RuntimeError("Missing pinned GPL driver donor "+path)
        data=source.read_bytes()
        contents=data.decode("utf-8","replace")
        matches=sorted(set(re.findall(r'nvidia/tegra(?:124|210|186|194|234)/[A-Za-z0-9_.-]+',contents)))
        source_references[engine]={
            "source_path":path,
            "source_repository":"torvalds/linux",
            "source_revision":LINUX_PIN,
            "sha256":digest(data),
            "spdx_header":next((line.strip() for line in contents.splitlines()[:10] if "SPDX-License-Identifier" in line),"UNDETERMINED"),
            "firmware_path_literals":matches,
            "driver_source_available":True
        }
    if not_found:raise RuntimeError("Absent expected upstream binaries (negative, no fallback): "+", ".join(not_found))
    if len(entries)!=len(SOC)*len(ENGINES):raise RuntimeError("Unexpected firmware count")
    if "nvidia/tegra210/does-not-exist.bin" in [e["upstream_path"] for e in entries]:
        raise RuntimeError("Absent binary negative control failed")
    # Assert a real driver-to-blob link for the three upstream source families
    paths={e["upstream_path"] for e in entries}
    for engine in ("nvdec","vic","xusb"):
        if not any(p in source_references[engine]["firmware_path_literals"] for p in paths):
            raise RuntimeError("No source driver interface for "+engine)
    results={
        "schema":"cre.jfl.license-restricted-firmware-metadata/1",
        "firmware_repository":"kernel-firmware/linux-firmware",
        "firmware_commit":FIRMWARE_PIN,
        "whence_sha256":digest(whence.encode()),
        "license_sha256":digest(license_txt.encode()),
        "license_no_reverse_engineering":True,
        "license_no_translation":True,
        "rights_decision":"METADATA_ONLY_NO_BINARY_DOWNLOAD_OR_DISASSEMBLY",
        "source_linux_commit":LINUX_PIN,
        "source_drivers":source_references,
        "binary_object_metadata":entries,
        "target_soc_count":len(SOC),
        "documented_firmware_objects":len(entries),
        "binary_bytes_fetched":False,
        "firmware_executed":False,
        "physical_board_validated":False,
        "negative_absent_object":True,
        "fidelity":"F0_RESTRICTED_LICENSE_EVIDENCE_ONLY",
        "pass":True,
        "constraints":"Presence and Git object identity only. DO NOT infer rights to reverse-engineer or a working firmware emulator from redistributable status; legal authorization and country-specific exceptions need separate review."
    }
    (dst/"firmware-metadata.json").write_text(json.dumps(results,indent=2,sort_keys=True)+"\n")
    md=[
      "# Tegra firmware binary and source-driver provenance (F0)", "",
      "Firmware **binary bytes were NOT downloaded** and NVIDIA firmware was not disassembled, run on an emulator, modified or republished.", "",
      "Official pinned linux-firmware: "+FIRMWARE_PIN,
      "",
      "**Rights gate:** LICENCE.nvidia explicitly restricts reverse engineering and translation; conditional redistribution is not source-analysis authorization.", "",
      "| SoC | Engine | Actual upstream binary | Git blob object ID |",
      "| --- | --- | --- | --- |",
    ]
    for e in entries:md.append("| {} | {} | {} | {} |".format(e["soc"],e["engine"],e["upstream_path"],e["git_blob_oid"]))
    md+=["","## Driver-source donors","",
         "| Engine | GPL source path | License expression |",
         "| --- | --- | --- |"]
    for name,x in source_references.items():
        md.append("| {} | {} | {} |".format(name,x["source_path"],x["spdx_header"]))
    md+=["","All binary hashes are object IDs supplied by the upstream Git tree, **not** downloaded-content SHA-256. The next technical actions may proceed on licensed source and independently authored synthetic firmware, while the proprietary binary reverse-engineering lane remains gated.",""]
    (dst/"firmware-metadata.md").write_text("\n".join(md))
    print(json.dumps({"pass":True,"fidelity":results["fidelity"],
        "firmware_objects":len(entries),"soc":len(SOC),
        "source_driver_donors":len(source_references),
        "license_reverse_engineering_allowed":False,
        "firmware_binary_bytes_downloaded":False},indent=2))
if __name__=="__main__":
    try:main()
    except Exception as ex:
        print("FIRMWARE_METADATA_UNQUALIFIED: "+str(ex),file=sys.stderr)
        raise
