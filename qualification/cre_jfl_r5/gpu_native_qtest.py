#!/usr/bin/env python3
"""Native Tegra X1 GPU BAR0 / host1x / TSEC QTest of an exact accepted QEMU.

Device-model register transitions only; this is NOT GPU rendering or physical
NVIDIA firmware validation. Public artifact and synthetic inputs only.
"""
import hashlib
import json
import pathlib
import re
import selectors
import subprocess
import sys

OUT=pathlib.Path("out")
QEMU=pathlib.Path("replay/tegra-qemu-system-aarch64")
EXPECTED_SHA="41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
GPU_BASE=0x57000000
HOST1X_BASE=0x54000000
TSEC_BASE=0x54500000

def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def exercise(machine, expected_id):
    argv=[str(QEMU), "-machine", machine, "-m", "1024",
          "-audio", "driver=none", "-nodefaults", "-display", "none",
          "-monitor", "none", "-serial", "none", "-S",
          "-qtest", "stdio"]
    proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,text=True,bufsize=1)
    events=[]
    prior=None
    stderr=""
    def send(command):
        if proc.poll() is not None:
            raise RuntimeError("QEMU exited before command: rc="+str(proc.returncode))
        proc.stdin.write(command+"\n")
        proc.stdin.flush()
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            if not sel.select(timeout=8):
                raise RuntimeError("QTest timeout: "+command)
        response=proc.stdout.readline().strip()
        events.append({"command":command,"response":response})
        if not response.startswith("OK"):
            raise RuntimeError("QTest rejected "+command+": "+repr(response))
        match=re.fullmatch(r"OK\s+0x([0-9a-fA-F]+)",response)
        return int(match.group(1),16) if match else None
    def read(addr):
        value=send("readl 0x%08x"%addr)
        if value is None:
            raise RuntimeError("readl lacked value at address 0x%08x"%addr)
        return value
    def write(addr,value):
        result=send("writel 0x%08x 0x%08x"%(addr,value))
        if result is not None:
            raise RuntimeError("unexpected write result")
    try:
        # Source-defined GPU ID reset and guest-id read-only behavior.
        id_before=read(GPU_BASE)
        if id_before!=expected_id:
            raise RuntimeError("GPU ID mismatch: observed %#x expected %#x"%(id_before,expected_id))
        write(GPU_BASE,0xDEADBEEF)
        id_after=read(GPU_BASE)
        if id_after!=expected_id:
            raise RuntimeError("GPU ID was writable, should be read-only")
        # GPU FIFO interrupt-trigger and W1C semantics in donor gpu.c.
        before=read(GPU_BASE+0x2a00)
        if before!=0:
            raise RuntimeError("nonzero GPU interrupt after reset %#x"%before)
        write(GPU_BASE+0x2638,0x00000001)
        raised=read(GPU_BASE+0x2a00)
        if raised&1!=1:
            raise RuntimeError("GPU FIFO interrupt status did not latch")
        write(GPU_BASE+0x2a00,0x00000001)
        cleared=read(GPU_BASE+0x2a00)
        if cleared&1:
            raise RuntimeError("GPU FIFO interrupt status did not clear")
        # Minimal read-only transport probes. No functional claims.
        host1x_read=read(HOST1X_BASE)
        tsec_read=read(TSEC_BASE+0x1118)
        if (tsec_read&2)!=2:
            raise RuntimeError("TSEC DMA busy/idle bit fixture expectation missing")
        return {
            "pass":True,"machine":machine,"gpu_expected_id":hex(expected_id),
            "gpu_id_before":hex(id_before),"gpu_id_after_negative_write":hex(id_after),
            "gpu_intr_reset":hex(before),"gpu_intr_latched":hex(raised),
            "gpu_intr_cleared":hex(cleared),
            "host1x_read_transport":hex(host1x_read),
            "tsec_dmatrfcmd_transport":hex(tsec_read),
            "events":events,"argv":argv,"cpu_stopped":True,
        }
    finally:
        prior=proc.poll()
        if prior is None: proc.terminate()
        try:
            _,stderr=proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _,stderr=proc.communicate(timeout=5)
        OUT.joinpath("qemu-stderr-"+machine+".txt").write_text(stderr[-12000:])
        OUT.joinpath("qtest-trace-"+machine+".json").write_text(json.dumps({
            "argv":argv,"events":events,"prior_exit":prior,
            "final_exit":proc.returncode,"stderr_tail":stderr[-1500:]
        },indent=2)+"\n")

def main():
    OUT.mkdir(exist_ok=True)
    actual=sha256(QEMU)
    if actual!=EXPECTED_SHA:
        raise RuntimeError("Pinned executable checksum mismatch: "+actual)
    result={"schema":"cre.jfl.tegra-gpu-qtest/1",
        "fidelity":"F1_NATIVE_GPU_MODEL_MMIO_ONLY",
        "donor":"yellows8/tegra_qemu",
        "donor_revision":"1e835d58bbf9ad818047ceba2257f1dcbda3911b",
        "source_binary_artifact_id":15339185789,
        "executable_sha256":actual,
        "gpu_rendering":False,"shader_isa_execution":False,
        "gp_fifo_command_execution":False,
        "physical_gpu_correlated":False,
        "vendor_firmware_used":False,
        "results":[],"pass":False}
    try:
        result["results"].append(exercise("tegrax1",0x12B000A1))
        result["results"].append(exercise("tegrax1plus",0x12E000A1))
        if result["results"][0]["gpu_expected_id"]==result["results"][1]["gpu_expected_id"]:
            raise RuntimeError("cross-machine GPU ID negative control failed")
        result["pass"]=True
    except Exception as exc:
        result["error"]=str(exc)
    finally:
        OUT.joinpath("verdict.json").write_text(json.dumps(result,indent=2)+"\n")
        print(json.dumps({"schema":result["schema"],"pass":result["pass"],
            "fidelity":result["fidelity"],
            "machines":[r["machine"] for r in result["results"]],
            "error":result.get("error")},indent=2))
    if not result["pass"]:sys.exit(1)

if __name__=="__main__":
    main()
