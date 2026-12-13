#!/usr/bin/env python3
"""Static SD8887 reset continuation; no execution across unadmitted MMIO.
Derived scalar observations only; no actual peripheral or CP15 semantics inferred.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess

PIN="c64f6938dd41b7e3b9e89642ba5eb4155e4b47b0"
BLOB="997c24a0e34b3ccabd41c63dd2150d03039f894c"
def require(ok,msg):
    if not ok:raise ValueError(msg)

def load():
    root="historical-qemu"
    require(subprocess.check_output(["git","-C",root,"rev-parse","HEAD"],text=True,timeout=10).strip()==PIN,"donor commit")
    p=Path(root)/"qualification/cre_wrt_r23_wave18/sd8887_qemu.py";src=p.read_bytes()
    require(hashlib.sha1(("blob "+str(len(src))+"\0").encode()+src).hexdigest()==BLOB,"donor blob")
    spec=importlib.util.spec_from_file_location("qemu_donor",p)
    q=importlib.util.module_from_spec(spec);spec.loader.exec_module(q);return q

def classify(q,image):
    entry,literal=q.prove_slice(image)
    require(q.word(image,entry+12)==0xe5901000,"same-address LDR r1,[r0] not reproduced")
    w=q.word(image,entry+16)
    require(w&0xfffff000==0xe59f0000,"control operand PC literal form")
    ctl_literal=entry+24+(w&4095);ctl_value=q.word(image,ctl_literal)
    require(q.word(image,entry+20)==0xee010f10,"MCR p15,0,r0,c1,c0,0 form")
    w=q.word(image,entry+24)
    require(w&0xfffff000==0xe59ff000,"indirect PC literal form")
    pc_literal=entry+32+(w&4095);dest=q.word(image,pc_literal)
    require(dest%4==0 and 0<=dest and dest+4<=len(image),"next target not image covered")
    return {"entry":hex(entry),"store_pc":hex(entry+8),"readback_pc":hex(entry+12),
      "readback_address_same_as_store":True,"readback_r1_consumed_in_next_three_instruction_forms":False,
      "control_operand_literal":hex(ctl_literal),"control_operand_value":hex(ctl_value),
      "cp15_control_transfer_pc":hex(entry+20),"next_pc_literal":hex(pc_literal),"next_target":hex(dest),
      "next_target_covered_by_download":True}

def main():
    report={"schema":"rdte.sd8887.static-reset-continuation/1","verdict":"NOT_RUN","cases":[],
      "claim_ceiling":"ORIGINAL_STATIC_INSTRUCTION_FORMS_AND_LITERALS_ONLY",
      "original_firmware_executed":False,"write_admitted":False,"peripheral_identity_proven":False,
      "native_boot":False,"full_cre":False,"physical_access":False}
    try:
        q=load();l=q.load_donor()
        for label,commit,size,digest,nloads,nsplits in l.SOURCES:
            _,data=l.obtain(commit,size,digest);groups,splits,counts=l.parse(data)
            require(counts[1]==nloads and len(splits)==nsplits and len(groups)==nsplits+1,"source framing")
            for i,records in enumerate(groups):
                normalized=records[0][0]>>28==10
                image=q.region_image(records,normalized);a=classify(q,image)
                require(a["control_operand_value"]=="0x177c" and a["next_target"]=="0x44","differential literal disagreement")
                # Negative controls change only local temporary analysis bytes; never execute.
                for pc in (int(a["readback_pc"],16),int(a["cp15_control_transfer_pc"],16),int(a["next_pc_literal"],16)):
                    mutated=bytearray(image);mutated[pc:pc+4]=b"\xff"*4
                    try:classify(q,mutated)
                    except (ValueError,AssertionError):pass
                    else:raise AssertionError("altered continuation accepted")
                report["cases"].append({"version":label,"source_commit":commit,"sha256":digest,"group":i,
                    "normalized":normalized,"low_sha256":hashlib.sha256(image).hexdigest(),"observation":a,"negative_controls":3})
        require(len(report["cases"])==5,"case count")
        report["verdict"]="PASS_PINNED_STATIC_RESET_CONTINUATION"
    except Exception as e:
        report["verdict"]="BLOCKED_OR_FALSIFIED";report["error"]={"type":type(e).__name__,"detail":str(e)[:250]}
    out=Path("out-sd8887-continuation");out.mkdir(exist_ok=True)
    (out/"receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print(json.dumps(report,sort_keys=True))
    return 0 if report["verdict"].startswith("PASS_") else 1

if __name__=="__main__":raise SystemExit(main())
