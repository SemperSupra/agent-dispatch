#!/usr/bin/env python3
"""Bounded GPL Tegra-QEMU source instrumentation for CRE internal vantages.

Patches exactly one known public revision of gpu.c. Neither decompiles vendor
firmware nor changes emulated clock, register, DMA or security behavior.
Only addresses, command IDs, sizes and status are logged, never DMA payload.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

PIN = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"
FILE = "hw/arm/tegra2/ahb/gpu/gpu.c"
def sha(data):
    return hashlib.sha256(data).hexdigest()
def git(root,*args):
    p = subprocess.run(["git","-C",str(root),*args], capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError("git failed: "+p.stderr[-1100:])
    return p.stdout.strip()

def insert_once(source,old,new,label):
    count=source.count(old)
    if count!=1:
        raise RuntimeError("Instrumentation anchor "+label+" count "+str(count))
    return source.replace(old,new,1)

def main():
    repo=Path("donor")
    out=Path("out")
    out.mkdir(exist_ok=True)
    if git(repo,"rev-parse","HEAD") != PIN:
        raise RuntimeError("Donor source revision mismatch")
    src=repo/FILE
    old_bytes=src.read_bytes()
    original=old_bytes.decode()
    modified=original
    # Every marker is emitted through QEMU's existing guest-errors logging
    # gate. A negative no-command arm must produce no device-internal events.
    anchor="        *out_addr |= addr & ((1ULL<<pte_lowbit)-1);\n    }\n\n    return res;\n}"
    change="""        *out_addr |= addr & ((1ULL<<pte_lowbit)-1);
    }

    qemu_log_mask(LOG_GUEST_ERROR,
                  "CRE_ACCEL_SENSOR kind=gmmu va=0x%" PRIx64 " pa=0x%" PRIx64 " status=%d\\n",
                  (uint64_t)addr, (uint64_t)*out_addr, (int)res);
    return res;
}"""
    modified=insert_once(modified,anchor,change,"GMMU page translation")
    anchor="""    res = dma_memory_rw(&address_space_memory, (*ptr) | ((*gva_tmp) & 0xFFF),
                          data, size,
                          dir,
                          MEMTXATTRS_UNSPECIFIED);
    return res;"""
    change="""    res = dma_memory_rw(&address_space_memory, (*ptr) | ((*gva_tmp) & 0xFFF),
                          data, size,
                          dir,
                          MEMTXATTRS_UNSPECIFIED);
    qemu_log_mask(LOG_GUEST_ERROR,
                  "CRE_ACCEL_SENSOR kind=dma gpuva=0x%" PRIx64 " pa=0x%" PRIx64 " bytes=%zu dir=%u status=%d\\n",
                  (uint64_t)*gva_tmp,
                  (uint64_t)((*ptr) | ((*gva_tmp) & 0xFFF)),
                  size, (unsigned)dir, (int)res);
    return res;"""
    modified=insert_once(modified,anchor,change,"GMMU-backed DMA")
    anchor="    uint32_t addr = cmdhdr.method_address;\n    dma_addr_t gva = 0, iova = 0, ptr = 0;"
    change="""    uint32_t addr = cmdhdr.method_address;
    dma_addr_t gva = 0, iova = 0, ptr = 0;
    qemu_log_mask(LOG_GUEST_ERROR,
                  "CRE_ACCEL_SENSOR kind=gpu_method id=0x%x argc=%zu\\n",
                  addr, argscount);"""
    modified=insert_once(modified,anchor,change,"GPU pushbuffer method")
    anchor="""            if (action->increment) {
                host1x_incr_syncpt(action->id);
            }"""
    change="""            if (action->increment) {
                qemu_log_mask(LOG_GUEST_ERROR,
                              "CRE_ACCEL_SENSOR kind=syncpt_request id=%u\\n",
                              (unsigned)action->id);
                host1x_incr_syncpt(action->id);
            }"""
    modified=insert_once(modified,anchor,change,"host1x syncpoint action")
    if modified.count("CRE_ACCEL_SENSOR")!=4:
        raise RuntimeError("Unexpected sensor marker count")
    src.write_text(modified)
    git(repo,"diff","--check")
    diff=git(repo,"diff","--",FILE)
    (out/"bounded-source-instrumentation.diff").write_text(diff+"\n")
    result={
        "schema":"cre.jfl.internal-gpu-sensor-source/1",
        "donor":"yellows8/tegra_qemu","donor_commit":PIN,
        "source_path":FILE,
        "original_source_sha256":sha(old_bytes),
        "instrumented_source_sha256":sha(modified.encode()),
        "sensor_kinds":["gmmu","dma","gpu_method","syncpt_request"],
        "logs_payload_bytes":False,"emulated_device_behavior_modified":False,
        "proprietary_firmware_analyzed":False,
        "implementation":"QEMU LOG_GUEST_ERROR gated on -d guest_errors",
        "pass":True
    }
    (out/"instrumentation-source-verdict.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("pass","donor_commit","original_source_sha256",
      "instrumented_source_sha256","sensor_kinds")},indent=2))
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("JFL_INTERNAL_SENSOR_INSTRUMENTATION_FAILED: "+str(e),file=sys.stderr)
        raise
