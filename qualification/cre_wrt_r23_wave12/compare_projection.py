#!/usr/bin/env python3
"""Compare independently executed field projections with previous original observations."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

OUT=Path("out-field-projection");OUT.mkdir(exist_ok=True)
PRIOR_HASHES=[
"28d1bfd2298ecac64cf17c80995ea23990649537f059aaac1754e58131dcde60",
"11b222df8f04bb6dd889cfbf937eefb766a3b97f9fba7181c32e8a7674fff865",
"767f5cd7a529d1b2f62e9febdcc1eb3046e9157e8e57df8c006c72d439dd365b",
"10c08193acc4a949b71a854e0ec6922d9cbd125ade950ce5007b0848e4622c3e"]
VECTORS=[(0,0,0),(16,32,1),(4660,21930,160),(65535,65535,0xffffffff)]
report={"schema":"rdte.wrt.independent-field-projection/1","verdict":"NOT_RUN",
        "claim_ceiling":"SELECTED_FIELDS_AGAINST_PREVIOUS_ORIGINAL_OBSERVATIONS_ONLY",
        "historical_run":47248492172,
        "historical_receipt_sha256":"28ac1400ba84be6c1ced00f691c9a9e04be7298d26aac77cc1171173009194dc",
        "excluded_fields":["hardware_identity","firmware_release","queue_addresses","actual_cookie_pointer","unknown_fields","command_completion"],
        "original_firmware_executed_this_job":False,"actual_hostcmd_response_generated":False,
        "native_driver_executed":False,"physical_device_accessed":False,"firmware_replaced":False,
        "f3_accepted":False,"cases":[]}

def sha(x):return hashlib.sha256(x).hexdigest()

def prior_projection(i):
    # Reconstruct the prior analysis-only normalized observation to verify its hash.
    # This never leaves the oracle as a packet, and the executable has no such path.
    region,mcast,cookie=VECTORS[i]
    b=bytearray(120)
    struct.pack_into("<H",b,0,3)
    b[14:20]=b"\xff"*6
    struct.pack_into("<I",b,40,cookie)
    b[8:10]=bytes((7,2))
    struct.pack_into("<H",b,12,mcast)
    struct.pack_into("<HHII",b,20,region,3,0x0903020c,0x2000)
    b[40]|=1
    assert sha(b)==PRIOR_HASHES[i],"prior observation hash mismatch"
    return [b[9],struct.unpack_from("<H",b,22)[0],struct.unpack_from("<H",b,12)[0],struct.unpack_from("<H",b,20)[0],b[40]]

try:
    executable=Path(sys.argv[1])
    raw=executable.read_bytes()
    assert raw[:6]==b"\x7fELF\x01\x01" and struct.unpack_from("<H",raw,18)[0]==40
    report["arm_elf_sha256"]=sha(raw)
    report["arm_elf_size"]=len(raw)
    report["compiler"]=subprocess.check_output(["arm-linux-gnueabihf-gcc","--version"],text=True).splitlines()[0]
    report["engine"]=subprocess.check_output(["qemu-arm","--version"],text=True).splitlines()[0]
    result=subprocess.check_output(["qemu-arm","-cpu","cortex-a9",str(executable)],text=True,timeout=45).splitlines()
    assert len(result)==5 and result[-1]=="PASS 4 11"
    for i,line in enumerate(result[:4]):
        fields=line.split()
        assert fields[0]=="OBS" and int(fields[1])==i
        values=list(map(int,fields[2:]))
        assert values==prior_projection(i)
        report["cases"].append({"case":i,"replicates":2,"selected_field_matches":5,"prior_normalized_sha256":PRIOR_HASHES[i]})
    report["negative_controls"]=11
    report["verdict"]="PASS_SELECTED_SOURCE_BUILT_FIELDS_AGAINST_ORIGINAL_OBSERVATIONS"
except Exception as ex:
    report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(ex).__name__,"detail":str(ex)[:250]}
(OUT/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps(report,sort_keys=True))
sys.exit(0 if report["verdict"].startswith("PASS_") else 1)
