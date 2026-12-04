#!/usr/bin/env python3
"""Public source-based GPU firmware loader crosswalk and original synthetic format tests.
No NVIDIA firmware bytes, secret keys, secure-boot bypass, or firmware execution.
"""
import hashlib
import json
import pathlib
import re
import struct
import subprocess
import sys

REV="7fbefcbf4b39643ab414454e6e4154865b333757"
ROOT="https://raw.githubusercontent.com/OE4T/linux-nvgpu/"+REV+"/drivers/gpu/nvgpu/"
PINS={
 "gr_header":("gk20a/gr_gk20a.h","2cd6a4f697e2f0ddffd1a04732959efec327f0d8"),
 "gr_loader":("gk20a/gr_gk20a.c","1eda853652564d45fe5a92a7accc5aa3b5c5391c"),
 "net_header":("gk20a/gr_ctx_gk20a.h","e75472c571d4cf7bd1d8ef03e177ddb601e780eb"),
 "net_loader":("gk20a/gr_ctx_gk20a.c","8b9ac3264fc74e3558854d2aed2847b42305fd16"),
 "gm20b_net_header":("gm20b/gr_ctx_gm20b.h","d33a2591e0a00c158ce48462ce1f0a49740f1c4d"),
 "acr_header":("gm20b/acr_gm20b.h","fad400816841b1e60d6cefea88c4b8426710ee6e"),
 "acr_loader":("gm20b/acr_gm20b.c","fe9cf93fc596f685049f96d1706cdd32accbc68c"),
 "ns_pmu":("common/pmu/pmu_fw.c","d71238a3128cafdccb063c7c4b0e9201b2774bdf"),
 "firmware":("os/linux/firmware.c","8f0344be72eab563d263731b994fed6c65bbecbb"),
}
def need(ok,message):
    if not ok: raise ValueError(message)
def blob(raw): return hashlib.sha1(f"blob {len(raw)}\0".encode()+raw).hexdigest()
def get(key,root):
    path,pin=PINS[key]; p=root/(key+".c")
    subprocess.run(["curl","-fsSL","--retry","1","--max-time","60",ROOT+path,"-o",str(p)],check=True)
    b=p.read_bytes()
    need(blob(b)==pin,"source pin "+key)
    return b.decode()
def macro(source,name):
    m=re.findall(r"^#define\s+"+re.escape(name)+r"\s+([^\n]+)",source,re.M)
    need(len(m)==1,"macro "+name)
    return m[0].strip()
def fields(source,name):
    m=re.search(r"struct\s+"+name+r"\s*\{(.*?)\};",source,re.S)
    need(m,"struct "+name)
    items=re.findall(r"\bu32\s+(\w+)\s*;",m[1])
    need(len(items)>0,"fields "+name)
    return items
def order(src,*needles):
    pos=0; result=[]
    for n in needles:
        i=src.find(n,pos); need(i>=pos,"missing ordered anchor "+n)
        result.append(src.count("\n",0,i)+1); pos=i+len(n)
    return result

# Deliberately artificial profile. Source header fixes field order/width and
# the first four microcode region IDs. Version/limits/coverage are our
# diagnostic acceptance policy, NOT assertions about real NVIDIA NETB files.
def parse_netb(raw):
    need(8<=len(raw)<=4096,"size")
    version,n=struct.unpack_from("<II",raw)
    need(version==1 and n==4,"synthetic profile version/count")
    end=8+12*n
    need(end<=len(raw),"region table")
    rows={}
    intervals=[]
    for i in range(n):
        rid,size,off=struct.unpack_from("<III",raw,8+12*i)
        need(rid in range(4) and rid not in rows,"region identity")
        need(size>0 and size%4==0 and off%4==0 and off>=end and off<=len(raw)
             and size<=len(raw)-off,"region extent")
        intervals.append((off,off+size));rows[rid]=raw[off:off+size]
    ordered=sorted(intervals)
    need(ordered[0][0]==end and ordered[-1][1]==len(raw),"coverage")
    need(all(x[1]==y[0] for x,y in zip(ordered,ordered[1:])),"overlap or gap")
    return rows

def fixture(payloads,order_ids):
    header=struct.pack("<II",1,len(order_ids)); table=b""; data=b""
    off=8+12*len(order_ids)
    for rid in order_ids:
        p=payloads[rid]
        table+=struct.pack("<III",rid,len(p),off+len(data));data+=p
    return header+table+data
def refuse(fn):
    try: fn()
    except (ValueError,struct.error): return True
    raise ValueError("negative accepted")
def set_u32(raw,off,v):
    a=bytearray(raw);struct.pack_into("<I",a,off,v);return bytes(a)

def main(root):
    root=pathlib.Path(root);root.mkdir(parents=True,exist_ok=False)
    s={k:get(k,root) for k in PINS}
    expected={
      "gr_header":{"GK20A_FECS_UCODE_IMAGE":"fecs.bin","GK20A_GPCCS_UCODE_IMAGE":"gpccs.bin"},
      "net_header":{"GK20A_NETLIST_IMAGE_B":"NETB_img.bin"},
      "acr_header":{"GM20B_PMU_UCODE_IMAGE":"gpmu_ucode_image.bin","GM20B_PMU_UCODE_DESC":"gpmu_ucode_desc.bin",
                    "GM20B_PMU_UCODE_SIG":"pmu_sig.bin","GM20B_FECS_UCODE_SIG":"fecs_sig.bin",
                    "GM20B_HSBIN_PMU_UCODE_IMAGE":"acr_ucode.bin","GM20B_HSBIN_PMU_BL_UCODE_IMAGE":"pmu_bl.bin"},
      "ns_pmu":{"NVGPU_PMU_NS_UCODE_IMAGE":"gpmu_ucode.bin"},
    }
    crosswalk=[]
    for key,items in expected.items():
        for m,f in items.items():
            need(macro(s[key],m)==json.dumps(f),"firmware name "+m)
            crosswalk.append({"macro":m,"filename":f,"source":key})
    need(macro(s["gm20b_net_header"],"GM20B_NETLIST_IMAGE_FW_NAME")=="GK20A_NETLIST_IMAGE_B","GM20B netlist selection")
    regnames=["FECS_UCODE_DATA","FECS_UCODE_INST","GPCCS_UCODE_DATA","GPCCS_UCODE_INST"]
    need([int(macro(s["net_header"],"NETLIST_REGIONID_"+x)) for x in regnames]==[0,1,2,3],"region IDs")
    need(fields(s["net_header"],"netlist_image_header")==["version","regions"],"header layout")
    need(fields(s["net_header"],"netlist_region")==["region_id","data_size","data_offset"],"region layout")
    need(fields(s["gr_header"],"gk20a_ctxsw_bootloader_desc")==["start_offset","size","imem_offset","entry_point"],"boot desc layout")
    orders={
       "fecs_gpccs":order(s["gr_loader"],"nvgpu_request_firmware(g, GK20A_FECS_UCODE_IMAGE, 0)","sizeof(struct gk20a_ctxsw_bootloader_desc)","nvgpu_request_firmware(g, GK20A_GPCCS_UCODE_IMAGE, 0)","gr_gk20a_init_ctxsw_ucode_segments(&ucode_info->fecs"),
       "secure_pmu":order(s["acr_loader"],"nvgpu_request_firmware(g, GM20B_PMU_UCODE_IMAGE, 0)","nvgpu_request_firmware(g, GM20B_PMU_UCODE_DESC, 0)","nvgpu_request_firmware(g, GM20B_PMU_UCODE_SIG, 0)","pmu->desc = (struct pmu_ucode_desc *)pmu_desc->data"),
       "netlist_regions":order(s["net_loader"],"netlist_fw = nvgpu_request_firmware(g, name, 0)","netlist = (struct netlist_image *)netlist_fw->data","netlist->regions[i].data_offset",*["case NETLIST_REGIONID_"+x+":" for x in regnames]),
       "linux_name_then_soc":order(s["firmware"],"do_request_firmware(dev, g->name, fw_name, flags)","if (!linux_fw && !(flags & NVGPU_REQUEST_FIRMWARE_NO_SOC))","platform->soc_name, fw_name, flags"),
       "nonsecure_pmu":order(s["ns_pmu"],"nvgpu_request_firmware(g, NVGPU_PMU_NS_UCODE_IMAGE, 0)","pmu->desc = (struct pmu_ucode_desc *)pmu->fw->data"),
    }
    # Exercise all 24 permutations and three original payload lengths, no
    # actual microcode semantics or loader execution.
    import itertools
    positives=0
    for words in (1,2,8):
        payloads={k:struct.pack("<I",0x11220000+k)*words for k in range(4)}
        for perm in itertools.permutations(range(4)):
            need(parse_netb(fixture(payloads,perm))==payloads,"synthetic data partition")
            positives+=1
    base=fixture({k:struct.pack("<I",k+1)*2 for k in range(4)},range(4))
    controls={}
    for label,bad in {
      "truncated_header":base[:7],"truncated_table":base[:55],"truncated_data":base[:-1],
      "unknown_version":set_u32(base,0,2),"huge_count":set_u32(base,4,0xffffffff),
      "duplicate_region":set_u32(base,20,0),"unknown_region":set_u32(base,8,4),
      "zero_size":set_u32(base,12,0),"huge_size":set_u32(base,12,0xffffffff),
      "unaligned_size":set_u32(base,12,3),"table_overlap":set_u32(base,16,8),
      "unaligned_offset":set_u32(base,16,57),"payload_overlap":set_u32(base,28,56),
      "offset_outside":set_u32(base,16,0xffffffff),"trailing_data":base+b"\0"*4,
    }.items(): controls[label]=refuse(lambda bad=bad:parse_netb(bad))
    controls["changed_source_blob"]=blob(s["net_header"].encode()+b" ")!=PINS["net_header"][1]
    controls["wrong_field_order"]=refuse(lambda:need(fields(s["net_header"].replace("u32 data_size;\n\tu32 data_offset;","u32 data_offset;\n\tu32 data_size;"),"netlist_region")==["region_id","data_size","data_offset"],"altered shape"))
    need(all(controls.values()),"controls")
    result={"classification":"PASS","scope":"pinned public driver source plus original synthetic NETB subset",
        "source_revision":REV,"source_blobs":{k:v[1] for k,v in PINS.items()},
        "firmware_name_crosswalk":crosswalk,"ordered_loader_anchors":orders,
        "region_ids":dict(enumerate(regnames)),"header_fields":["version","regions"],
        "region_fields":["region_id","data_size","data_offset"],
        "ctxsw_bootloader_descriptor_fields":["start_offset","size","imem_offset","entry_point"],
        "synthetic_cases":positives,"negative_controls":controls,
        "vendor_blob_bytes":0,"original_firmware_disassembled":False,
        "original_driver_executed":False,"actual_NETB_format_qualified":False}
    (root/"result.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    (root/"synthetic-netb.bin").write_bytes(base)
    print("R81_LOADER",json.dumps(result,sort_keys=True))
if __name__=="__main__": main(sys.argv[1])
