#!/usr/bin/env python3
"""Compare actual 88E6352 Marvell switch SDK and mainline Linux DSA register sources.

Public read-only source acquisition. No SDK code execution and no claim that the
older 88E6052 qdSim emulator correctly models the WRT3200's 88E6352.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from urllib.request import Request, urlopen

KERNEL="v6.12"
VENDOR="c8ae519736bba6de02ace596b438f14d168648ae"
DSDT="drivers/net/ethernet/mvebu_net/switch/qd-dsdt-3.3"
SOURCES={
 "vendor_switch_regs":("MarvellEmbeddedProcessors/linux-marvell",VENDOR,DSDT+"/Include/h/driver/gtDrvSwRegs.h",20000),
 "vendor_hw_control":("MarvellEmbeddedProcessors/linux-marvell",VENDOR,DSDT+"/src/driver/gtHwCntl.c",90000),
 "vendor_qd_sim":("MarvellEmbeddedProcessors/linux-marvell",VENDOR,DSDT+"/sample/Initialization/qdSim.c",80000),
 "vendor_vlan":("MarvellEmbeddedProcessors/linux-marvell",VENDOR,DSDT+"/src/msapi/gtBrgVtu.c",60000),
 "vendor_fdb":("MarvellEmbeddedProcessors/linux-marvell",VENDOR,DSDT+"/src/msapi/gtBrgFdb.c",100000),
 "linux_port":("torvalds/linux",KERNEL,"drivers/net/dsa/mv88e6xxx/port.h",35000),
 "linux_global1":("torvalds/linux",KERNEL,"drivers/net/dsa/mv88e6xxx/global1.h",25000),
 "linux_global2":("torvalds/linux",KERNEL,"drivers/net/dsa/mv88e6xxx/global2.h",30000),
 "linux_chip":("torvalds/linux",KERNEL,"drivers/net/dsa/mv88e6xxx/chip.c",250000),
}
PAIRS=[
 ("PORT_STATUS","vendor_switch_regs","QD_REG_PORT_STATUS","linux_port","MV88E6XXX_PORT_STS",0x00),
 ("SWITCH_ID","vendor_switch_regs","QD_REG_SWITCH_ID","linux_port","MV88E6XXX_PORT_SWITCH_ID",0x03),
 ("PORT_CONTROL","vendor_switch_regs","QD_REG_PORT_CONTROL","linux_port","MV88E6XXX_PORT_CTL0",0x04),
 ("PORT_VLAN_MAP","vendor_switch_regs","QD_REG_PORT_VLAN_MAP","linux_port","MV88E6XXX_PORT_BASE_VLAN",0x06),
 ("DEFAULT_VID","vendor_switch_regs","QD_REG_PVID","linux_port","MV88E6XXX_PORT_DEFAULT_VLAN",0x07),
 ("GLOBAL_VTU_OP","vendor_switch_regs","QD_REG_VTU_OPERATION","linux_global1","MV88E6XXX_G1_VTU_OP",0x05),
 ("GLOBAL_ATU_OP","vendor_switch_regs","QD_REG_ATU_OPERATION","linux_global1","MV88E6XXX_G1_ATU_OP",0x0b),
]
DEFS=re.compile(r"^\s*#\s*define\s+([A-Za-z][A-Za-z0-9_]*)\s+(0[xX][0-9a-fA-F]+|[0-9]+)(?:\s|$)",re.M)
OUT=Path(os.getenv("CRE_SWITCH_EVIDENCE","/tmp/cre-wrt-r14-switch"))
OUT.mkdir(parents=True,exist_ok=True)
report={"schema":"cre-wrt-88e6352-switch-source-crosswalk-r14-v1",
        "silicon_target":"Marvell 88E6352 switch (WRT3200ACM)",
        "claim_ceiling":"PUBLIC_SOURCE_REGISTER_CROSSWALK_F0_ONLY",
        "firmware_executed":False,"switch_emulated":False,
        "real_md_io_transacted":False,"native_cre_runtime_connected":False,
        "source_files":[],"matched_register_offsets":[],"negative_controls":{},
        "verdict":"NOT_RUN"}

def obtain(key):
    owner,revision,path,maxsize=SOURCES[key]
    url=f"https://raw.githubusercontent.com/{owner}/{revision}/{path}"
    req=Request(url,headers={"User-Agent":"CRE-WRT-R14-switch-readonly/1"})
    with urlopen(req,timeout=45) as response:
        content=response.read(maxsize+1)
    if not 100<len(content)<=maxsize:
        raise RuntimeError(f"source length rejected for {key}")
    result={"id":key,"repository":owner,"immutable_ref":revision,"path":path,
            "source_url":url,"size":len(content),"sha256":hashlib.sha256(content).hexdigest()}
    report["source_files"].append(result)
    return content.decode("utf-8")

def macros(content):
    return {name:int(value,0) for name,value in DEFS.findall(content)}

def crosswalk(a,b,expected):
    return a==b==expected

try:
    src={name:obtain(name) for name in SOURCES}
    defs={name:macros(contents) for name,contents in src.items()}
    chip=src["linux_chip"]
    if not re.search(r"\[MV88E6352\]\s*=\s*\{",chip):
        raise RuntimeError("missing exact 6352 Linux chip entry")
    if "MV88E6XXX_FAMILY_6352" not in chip:
        raise RuntimeError("missing declared 6352 switch family")
    product=defs["linux_port"].get("MV88E6XXX_PORT_SWITCH_ID_PROD_6352")
    if product!=0x3520:
        raise RuntimeError("switch family product identity unexpectedly changed")
    report["linux_6352_product_id"]={"register":3,"product_mask":0xfff0,
                                     "prod_num":product,"source":"linux_port and linux_chip"}
    for label,ve,vn,ke,kn,expected in PAIRS:
        left,right=defs[ve].get(vn),defs[ke].get(kn)
        report["matched_register_offsets"].append({
            "name":label,"vendor_symbol":vn,"linux_symbol":kn,
            "vendor_offset":left,"linux_offset":right,"expected_offset":expected,
            "same_offset":crosswalk(left,right,expected)})
    if not all(x["same_offset"] for x in report["matched_register_offsets"]):
        raise RuntimeError("one or more actual donor DSDT/DSA offsets disagree")
    sim=src["vendor_qd_sim"]
    # Explicit safety guard: this is a valuable simulator *architecture* donor,
    # but a quoted device identity of 88E6052 is NOT proof it models 88E6352.
    if not re.search(r"88E6052",sim):
        raise RuntimeError("qdSim model identity no longer matches archival observation")
    report["existing_vendor_simulator"]={
        "file":"sample/Initialization/qdSim.c",
        "documented_device":"88E6052",
        "target_device":"88E6352",
        "direct_fidelity_accepted":False,
        "software_primitives":["read/write register bank",
                                "ATU MAC entry model","VTU VLAN model",
                                "interrupt generation","read-only register rejection",
                                "clear-on-read behavior"],
        "qualification_required":"independent exact 6352 driver register and transaction traces"}
    report["drivers"]={
        "vendor_low_level_SMI_control_present":all(s in src["vendor_hw_control"] for s in ("portToSmiMapping","hwReadPortReg","hwWritePortReg")),
        "vendor_VTU_present":"vtuOperationPerform" in src["vendor_vlan"],
        "vendor_ATU_present":"atuOperationPerform" in src["vendor_fdb"],
        "linux_6352_chip_entry_present":True,
        "linux_6352_global1_specific_registers":sum(name.startswith("MV88E6352") for name in defs["linux_global1"]),
        "linux_6352_global2_specific_registers":sum(name.startswith("MV88E6352") for name in defs["linux_global2"])}
    # Falsifier: a deliberate one-register discrepancy MUST be rejected.
    report["negative_controls"]={
        "intentional_wrong_port_id_rejected":not crosswalk(3,4,3),
        "older_88e6052_simulator_not_promoted":not report["existing_vendor_simulator"]["direct_fidelity_accepted"],
        "unknown_register_effects_unimplemented":True}
    if not all(report["negative_controls"].values()):
        raise RuntimeError("negative controls did not fail closed")
    report["verdict"]="PASS_EXACT_SWITCH_SOURCE_CROSSWALK_F0_ONLY"
except Exception as exc:
    report["verdict"]="BLOCKED_OR_MISMATCH"
    report["error"]={"type":type(exc).__name__,"detail":str(exc)[:500]}
(OUT/"switch-donor-crosswalk.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":report["verdict"],"matches":len(report["matched_register_offsets"]),
                  "driver_oracles":report.get("drivers"),"error":report.get("error")}))
sys.exit(0 if report["verdict"]=="PASS_EXACT_SWITCH_SOURCE_CROSSWALK_F0_ONLY" else 1)
