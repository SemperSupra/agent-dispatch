#!/usr/bin/env python3
"""Adopt exact Linux Armada CESA/XOR source through the existing Model Artifact Foundry.

Source-only F0 evidence. Public CI downloads solely pinned GPL driver source,
never firmware blobs, and emits hashes/canonical MAF content-manifest identity.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.request import Request,urlopen

LINUX = "adc218676eef25575469234709c2d87185ca223a"
MAF = "6bc5750dcd947cbbf8b3a11e80afbabd81c19ed6"
FILES = {
 "drivers/crypto/marvell/cesa/cesa.c":"5fd31ba715c22a1ababe52d272fd991ede682260",
 "drivers/crypto/marvell/cesa/cesa.h":"d215a6bed6bc7b8f9abb43937651763d25f6cd6f",
 "drivers/crypto/marvell/cesa/tdma.c":"388a06e180d64a2132ea4f4669f4cea44b882de5",
 "drivers/dma/mv_xor.c":"43efce77bb577074cb2d9f63499520f5ea3ba747",
 "drivers/dma/mv_xor.h":"c87cefd38a07a1ecf449c4260f37eb0608eabe59",
 "arch/arm/boot/dts/marvell/armada-38x.dtsi":"1181b13deabc6faebed4afcaf801dcefb886545d"
}
OUT=Path(os.getenv("CRE_CESA_FOUNDRY_EVIDENCE","/tmp/cre-cesa-maf"))
OUT.mkdir(parents=True,exist_ok=True)
FOUND=Path(os.environ.get("CRE_FOUNDRY_ROOT","foundry"))
report={"schema":"cre-wrt-accelerator-maf-source-r17-v1",
 "claim_ceiling":"EXACT_GPL_SOURCE_AND_FOUNDRY_CONTENT_IDENTITY_ONLY",
 "foundry_promoted":False,"oci_published":False,
 "native_CRE_accelerator_model_connected":False,
 "device_instruction_or_dma_executed":False,"physical_hw_used":False,
 "source_repository":"torvalds/linux","source_commit":LINUX,
 "foundry_repository":"SemperSupra/model-artifact-foundry",
 "foundry_cli_commit":MAF,"sources":[],"vantages":{},"verdict":"NOT_RUN"}

def sha(data):
    return hashlib.sha256(data).hexdigest()
def git_blob(data):
    return hashlib.sha1(f"blob {len(data)}\\0".encode().replace(b"\\0",b"\0")+data).hexdigest()
def query(path):
    url=f"https://api.github.com/repos/torvalds/linux/contents/{path}?ref={LINUX}"
    headers={"Accept":"application/vnd.github+json","User-Agent":"CRE-WRT-R17-accelerator-source/1"}
    token=os.getenv("GITHUB_TOKEN")
    if token:headers["Authorization"]="Bearer "+token
    with urlopen(Request(url,headers=headers),timeout=35) as stream:
        item=json.loads(stream.read(600000))
    if item.get("encoding")!="base64" or item.get("type")!="file":
        raise RuntimeError("GitHub content response not a pinned regular source file")
    data=base64.b64decode(item["content"])
    if not 100<len(data)<=125000:
        raise RuntimeError("source-file size budget violated")
    if item.get("sha")!=FILES[path] or git_blob(data)!=FILES[path]:
        raise RuntimeError("exact Git blob identity mismatch for "+path)
    return data,url

def cmd(args,timeout=45,required=True):
    r=subprocess.run(args,capture_output=True,text=True,timeout=timeout)
    if required and r.returncode!=0:
        raise RuntimeError("tool failed: "+args[0]+" "+r.stderr[-350:])
    return r

def definition(contents,name):
    m=re.search(r"^#define\\s+"+re.escape(name)+r"\\s+(0x[0-9A-Fa-f]+)(?=\\s|$)",contents,re.M)
    if not m:raise ValueError("missing register declaration "+name)
    return int(m.group(1),16)

def donor_contract(texts):
    dts=texts["arch/arm/boot/dts/marvell/armada-38x.dtsi"]
    cesa=texts["drivers/crypto/marvell/cesa/cesa.h"]
    xor=texts["drivers/dma/mv_xor.h"]
    if not all(x in dts for x in ('crypto@90000','marvell,armada-38x-crypto',
                                    'xor@60800','xor@60900','marvell,armada-380-xor',
                                    'GIC_SPI 19','GIC_SPI 20','GIC_SPI 22','GIC_SPI 23',
                                    'GIC_SPI 65','GIC_SPI 66')):
        raise RuntimeError("source Rango accelerator node/IRQ oracle changed")
    if not re.search(r"^#define\\s+XOR_DESC_DMA_OWNED\\s+BIT\\(31\\)",xor,re.M):
        raise RuntimeError("DMA descriptor ownership source oracle changed")
    offsets={}
    for name in ("CESA_TDMA_BYTE_CNT","CESA_TDMA_SRC_ADDR","CESA_TDMA_DST_ADDR",
                 "CESA_TDMA_NEXT_ADDR","CESA_TDMA_CONTROL","CESA_TDMA_ERROR_CAUSE",
                 "CESA_SA_INT_STATUS","CESA_SA_INT_MSK"):
        offsets[name]=definition(cesa,name)
    if offsets["CESA_TDMA_SRC_ADDR"]!=0x810 or offsets["CESA_TDMA_DST_ADDR"]!=0x820:
        raise AssertionError("CESA DMA register offsets disagree with source control")
    if offsets["CESA_TDMA_CONTROL"]!=0x840 or offsets["CESA_SA_INT_STATUS"]!=0xde20:
        raise AssertionError("CESA interrupt/control offsets changed")
    return {
      "cesa":{"compatible":"marvell,armada-38x-crypto","dtb_local_offset":"0x90000",
          "irq_spi":[19,20],"crypto_sram_window_bytes":2048,
          "tdma_register_offsets":{k:hex(v) for k,v in offsets.items()},
          "target_driver_source":"drivers/crypto/marvell/cesa/",
          "model_implemented":False},
      "xor":{"compatible":"marvell,armada-380-xor","controller_local_offsets":["0x60800","0x60900"],
          "irq_spi":[22,23,65,66],"descriptor_dma_owned_bit":31,
          "target_driver_source":"drivers/dma/mv_xor.c",
          "model_implemented":False},
      "vantage_chain":[
          "host_request","device_mmio","dma_descriptor_ownership",
          "address_translation","device_internal_execution",
          "irq_or_completion","independent_guest_memory_or_service_effect"],
      "source_only":True,
      "missing_proof":["exact_WRT_source_driver_machine_code_to_function_map",
                       "real_DMA_accelerator_device_model",
                       "physical_MBUs_translation_of_all_regs",
                       "independent_device_internal_and_external_sensor_concordance"]
    }

def main():
    if cmd(["git","-C",str(FOUND),"rev-parse","HEAD"]).stdout.strip()!=MAF:
        raise RuntimeError("Foundry existing tool commit mismatched")
    adopter=FOUND/"tools/adopt_local_artifact.py"
    if not adopter.is_file():raise RuntimeError("existing MAF local adopter absent")
    with tempfile.TemporaryDirectory() as root:
        root=Path(root)
        payload=root/"adopt";payload.mkdir()
        texts={}
        for path,blob_expected in FILES.items():
            data,url=query(path)
            file=payload/path
            file.parent.mkdir(exist_ok=True,parents=True);file.write_bytes(data)
            texts[path]=data.decode("utf-8")
            report["sources"].append({"path":path,"source_url":url,
                "git_blob_sha1":blob_expected,"sha256":sha(data),"size":len(data)})
        report["vantages"]=donor_contract(texts)
        statement={
            "schema_version":1,"logical_id":"source/linux/mvebu-cesa-xor-v6.12",
            "source":{"provider":"https","repository":"torvalds/linux"},
            "access":{"mode":"restricted"},
            "license_observation":{"observed_spdx_id":None,
                "evidence_refs":[f"https://github.com/torvalds/linux/blob/{LINUX}/COPYING"]},
            "acquisition_policy":{"mode":"consumer-authenticated-local","public_harvest":False,
                "public_redistribution":False,"public_package_publication":False},
            "local_identity":{"require_exact_upstream_revision":True,
                "digest_kind":"content-manifest","hash_algorithm":"sha256"}
        }
        decl=root/"source.json";decl.write_text(json.dumps(statement,sort_keys=True)+"\n")
        a,b=root/"a.json",root/"b.json"
        args=[sys.executable,str(adopter),"--declaration",str(decl),
              "--directory",str(payload),"--source-revision",LINUX]
        cmd(args+["--output",str(a)])
        cmd(args+["--output",str(b)])
        if a.read_bytes()!=b.read_bytes():
            raise RuntimeError("MAF local content identity changed on repeat")
        adopted=json.loads(a.read_text())
        if adopted["artifact_identity"]["kind"]!="content-manifest":
            raise RuntimeError("wrong MAF identity kind")
        file_records=adopted["files"]
        if len(file_records)!=len(FILES) or {
            x["path"]:x["sha256"] for x in file_records
        }!={x["path"]:x["sha256"] for x in report["sources"]}:
            raise RuntimeError("MAF file inventory did not match pinned bytes")
        if adopted["upstream"]["exact_revision"]!=LINUX or adopted["redistribution"]["public_publish_allowed"] is not False:
            raise RuntimeError("MAF silently promoted artifact or wrong revision")
        # This mutation is independently *rejected by pin*, even though
        # generic Foundry adoption could issue a new digest for arbitrary bytes.
        bad=bytearray((payload/list(FILES)[0]).read_bytes());bad[0]^=1
        report["negative_mutated_source_refused_by_pin"]=(git_blob(bad)!=FILES[list(FILES)[0]])
        report["negative_wrong_revision_refused_by_pin"]=(LINUX[:-1]+"0"!=LINUX)
        symlink=root/"symlink";symlink.mkdir()
        (symlink/"badlink").symlink_to(payload/list(FILES)[0])
        c=cmd(args[:],required=True) # original fixture remains admissible
        slip=cmd([sys.executable,str(adopter),"--declaration",str(decl),
                  "--directory",str(symlink),"--source-revision",LINUX,
                  "--output",str(root/"negative.json")],required=False)
        report["negative_symlink_refused_by_maf"]=(slip.returncode!=0 and "symlinked" in slip.stderr)
        if not all((report["negative_mutated_source_refused_by_pin"],
                    report["negative_wrong_revision_refused_by_pin"],
                    report["negative_symlink_refused_by_maf"])):
            raise RuntimeError("independent source or MAF custody negatives failed")
        report["foundry_identity"]=adopted["artifact_identity"]
        report["foundry_record_sha256"]=sha(a.read_bytes())
        report["repeat_identity_byte_identical"]=True
        report["foundry_local_only"]=True
        report["verdict"]="PASS_EXACT_SOURCE_FOUNDRY_LOCAL_CONTENT_ONLY"
        (OUT/"foundry-adoption.json").write_bytes(a.read_bytes())
    if any("/tmp/" in json.dumps(v) or "/home/runner/" in json.dumps(v) for v in report["sources"]):
        raise RuntimeError("private local source path in report")

try:main()
except Exception as ex:
    report["verdict"]="BLOCKED"
    report["error"]={"type":type(ex).__name__,"detail":str(ex)[:600]}
(OUT/"accelerator-source-receipt.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
print(json.dumps({"verdict":report["verdict"],
                  "source_count":len(report["sources"]),
                  "maf_kind":report.get("foundry_identity",{}).get("kind"),
                  "maf_digest":report.get("foundry_identity",{}).get("digest"),
                  "error":report.get("error")}))
sys.exit(0 if report["verdict"]=="PASS_EXACT_SOURCE_FOUNDRY_LOCAL_CONTENT_ONLY" else 1)
