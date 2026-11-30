#!/usr/bin/env python3
"""Extract exact NXP mwifiex source-only host-command/event catalog for SD8887 research.

This is not evidence that any particular sd8887 firmware build implements every
command listed by the shared, multi-chip host driver.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from urllib.request import Request,urlopen

PIN="2e481212d262758cbd4d0fc7ea95a2ad5f704bc3"
BASE=f"https://raw.githubusercontent.com/nxp-imx/mwifiex/{PIN}/mlan"
FILES={"commands":"mlan_hostcmd_ids.h","events":"mlan_event_ids.h"}
RE_ENTRY=re.compile(r"ENUM_ELEMENT\s*\(\s*([A-Za-z_][A-Za-z_0-9]*)\s*,\s*(0x[0-9a-fA-F]+|\d+)\s*\)")
REQUIRED={
 "commands":{"HostCmd_CMD_MAC_REG_ACCESS":0x19,"HostCmd_CMD_BBP_REG_ACCESS":0x1a,
             "HostCmd_CMD_RF_REG_ACCESS":0x1b,"HostCmd_CMD_CAU_REG_ACCESS":0xed,
             "HostCmd_CMD_802_11_KEY_MATERIAL":0x5e,
             "HostCmd_CMD_MGMT_IE_LIST":0xf2,"HostCmd_CMD_STA_CONFIGURE":0x23f},
 "events":{"EVENT_LINK_LOST":0x03,"EVENT_CHANNEL_SWITCH":0x15,
           "EVENT_RADAR_DETECTED":0x53,"EVENT_CHANNEL_REPORT_RDY":0x54},
}
OUTPUT=Path(os.getenv("CRE_SDIO_ABI_EVIDENCE","/tmp/cre-wrt-r09-sdio-abi"))
OUTPUT.mkdir(parents=True,exist_ok=True)
report={"schema":"cre-sd8887-host-abi-source-r09-v1",
        "source_repo":"nxp-imx/mwifiex","source_commit":PIN,
        "claim_ceiling":"MULTICHIP_HOST_SOURCE_ID_CATALOG_ONLY",
        "stock_firmware_command_support_proven":False,
        "firmware_instruction_executed":False,
        "sdio_device_emulated":False,
        "physical_rf":False,
        "source_files":[],"families":{},"verdict":"NOT_RUN"}

def acquire(name):
    url=f"{BASE}/{name}"
    with urlopen(Request(url,headers={"User-Agent":"CRE-WRT-R09-SDIO-ABI/1"}),timeout=45) as stream:
        data=stream.read(131_073)
    if len(data)<1024 or len(data)>131_072:
        raise ValueError("source length outside permitted envelope")
    return url,data

def extract(contents,kind):
    lines=contents.decode("utf-8").splitlines()
    hits=[]
    for index,line in enumerate(lines,1):
        for m in RE_ENTRY.finditer(line):
            hits.append({"symbol":m.group(1),"id":int(m.group(2),0),"source_line":index})
    names=[v["symbol"] for v in hits]
    if len(names)!=len(set(names)):
        raise ValueError("duplicate source symbol")
    ids=[v["id"] for v in hits]
    if len(ids)!=len(set(ids)):
        raise ValueError("numeric aliases require separate review")
    if len(hits)<(150 if kind=="commands" else 70):
        raise ValueError("unexpectedly small host ABI file")
    table={x["symbol"]:x["id"] for x in hits}
    for name,expected in REQUIRED[kind].items():
        if table.get(name)!=expected:
            raise ValueError(f"missing/changed {name}")
    return hits

try:
    for kind,name in FILES.items():
        url,data=acquire(name)
        ids=extract(data,kind)
        report["source_files"].append({"path":f"mlan/{name}","source_url":url,
                                        "sha256":hashlib.sha256(data).hexdigest(),
                                        "bytes":len(data)})
        report["families"][kind]={"count":len(ids),"entries":ids,
                                  "required_host_oracle_names":REQUIRED[kind]}
    report["comparison"]={"commands":report["families"]["commands"]["count"],
                          "events":report["families"]["events"]["count"],
                          "source_semantics":"shared multi-chip NXP host definitions only"}
    report["verdict"]="PASS_PINNED_HOST_ABI_SOURCE_ONLY"
except Exception as exc:
    report["verdict"]="BLOCKED"
    report["error"]={"type":type(exc).__name__,"message":str(exc)[:280]}
(OUTPUT/"sd8887-host-abi.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":report["verdict"],"summary":report.get("comparison"),
                  "error":report.get("error")}))
sys.exit(0 if report["verdict"]=="PASS_PINNED_HOST_ABI_SOURCE_ONLY" else 1)
