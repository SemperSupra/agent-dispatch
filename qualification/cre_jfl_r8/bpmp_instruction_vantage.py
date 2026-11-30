#!/usr/bin/env python3
"""CRE BPMP instruction-block vantage vs independently observed guest RAM effect.

Runs original, independently authored tiny ARM7TDMI synthetic firmware on a
pinned public Tegra X1 QEMU machine. Translated-block observations are
independent from QTest memory readback but not a physical Jetson witness.
Model Artifact Foundry owns the exact binary's canonical content identity.
"""
import hashlib
import json
import pathlib
import re
import selectors
import shutil
import subprocess
import tempfile
import time

OUT=pathlib.Path("out")
QEMU=pathlib.Path("replay/tegra-qemu-system-aarch64")
FIRMWARE=pathlib.Path("firmware/bpmp-witness.bin")
MAF=pathlib.Path("foundry/tools/adopt_local_artifact.py")
MARKER=0x40011000
VALUE=0x4A464C31
PIN_QEMU="41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
PIN_FW="ede0b705857c4a6ff7c360377d2ad88f9f706a04aefdd11dc0dfd4662a1146fd"
PIN_MAF="6bc5750dcd947cbbf8b3a11e80afbabd81c19ed6"
FW_SOURCE_COMMIT="06e3eb375594426e7c725101dda84b55ce8daa33"

def sha(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def exec_check(argv):
    p=subprocess.run(argv,capture_output=True,text=True,timeout=45)
    if p.returncode:raise RuntimeError("exec failed: %r %s"%(argv,p.stderr[-750:]))
    return p.stdout
def qtest_run(stopped):
    mode="stopped" if stopped else "running"
    trace=OUT/(mode+"-bpmp-asm.txt")
    argv=[str(QEMU),"-machine","tegrax1","-m","1024",
          "-bootloader",str(FIRMWARE),"-audio","driver=none",
          "-nodefaults","-display","none","-monitor","none","-serial","none",
          "-no-reboot","-d","in_asm","-D",str(trace)]
    if stopped:argv.append("-S")
    argv.extend(("-qtest","stdio"))
    proc=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,text=True,bufsize=1)
    data=[]
    error=None
    try:
        for _ in range(45):
            if proc.poll() is not None:
                raise RuntimeError("QEMU terminated before CPU witness")
            request="readl 0x%08x"%MARKER
            proc.stdin.write(request+"\n")
            proc.stdin.flush()
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout,selectors.EVENT_READ)
                if not sel.select(timeout=3):
                    raise RuntimeError("QTest blocked")
            line=proc.stdout.readline().strip()
            m=re.fullmatch(r"OK\s+0x([0-9a-fA-F]+)",line)
            if not m:raise RuntimeError("QTest read not accepted "+line)
            val=int(m.group(1),16)
            data.append(val)
            if stopped or val==VALUE:break
            time.sleep(0.05)
    except Exception as e:error=str(e)
    finally:
        prior=proc.poll()
        if prior is None:proc.terminate()
        try:
            _,stderr=proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            _,stderr=proc.communicate(timeout=5)
    if error:raise RuntimeError(error+" stderr="+stderr[-800:])
    if not trace.exists():raise RuntimeError("No QEMU TCG translation-block trace")
    content=trace.read_text(errors="replace")
    if len(content)>4000000:raise RuntimeError("Unbounded QEMU instruction trace")
    # TCG in_asm prints translated guest instruction blocks. This by itself
    # is not a cycle-accurate trace; the write/readback proves guest execution.
    bpmp_pc=bool(re.search(r"(?i)0x0*40010000\b",content))
    return {"mode":mode,"readback_words":[hex(v) for v in data],
            "translated_bpmp_entry_pc_seen":bpmp_pc,
            "trace_sha256":sha(trace),"trace_bytes":trace.stat().st_size,
            "prior_exit":prior,"final_exit":proc.returncode,
            "stderr_tail":stderr[-1000:],"command":argv}

def maf_local():
    if exec_check(["git","-C","foundry","rev-parse","HEAD"]).strip()!=PIN_MAF:
        raise RuntimeError("Wrong Foundry source revision")
    with tempfile.TemporaryDirectory() as directory:
        root=pathlib.Path(directory)
        payload=root/"payload";payload.mkdir()
        shutil.copyfile(FIRMWARE,payload/FIRMWARE.name)
        declaration={
            "schema_version":1,
            "logical_id":"firmware/tegra210/bpmp/cre-original-synthetic-arm7",
            "source":{"provider":"https","repository":"SemperSupra/agent-dispatch"},
            "access":{"mode":"restricted","provider_account_required":False,
                      "terms_acceptance_required":False,"token_required":False,
                      "dependent_acceptance":[]},
            "license_observation":{"observed_spdx_id":None,
                      "evidence_refs":["https://github.com/SemperSupra/agent-dispatch/pull/1085"]},
            "acquisition_policy":{"mode":"consumer-authenticated-local",
                        "public_harvest":False,"public_redistribution":False,
                        "public_package_publication":False},
            "local_identity":{"require_exact_upstream_revision":True,
                       "digest_kind":"content-manifest","hash_algorithm":"sha256"}
        }
        desc=root/"declaration.json"
        desc.write_text(json.dumps(declaration,indent=2)+"\n")
        output=root/"identity.json"
        command=["python3",str(MAF),"--declaration",str(desc),
                "--directory",str(payload),"--source-revision",FW_SOURCE_COMMIT,
                "--output",str(output)]
        exec_check(command)
        record=json.loads(output.read_text())
        if record["files"]!=[{"path":FIRMWARE.name,
                "size_bytes":FIRMWARE.stat().st_size,"sha256":PIN_FW}]:
            raise RuntimeError("Foundry adoption did not match original BPMP bytes")
        if record["artifact_identity"]["kind"]!="content-manifest":
            raise RuntimeError("Incorrect Foundry identity kind")
        (OUT/"maf-firmware-manifest.json").write_text(json.dumps(record,indent=2)+"\n")
        return record["artifact_identity"]["digest"]

def main():
    OUT.mkdir(exist_ok=True)
    if sha(QEMU)!=PIN_QEMU:raise RuntimeError("Exact verified QEMU binary mismatch")
    if sha(FIRMWARE)!=PIN_FW or FIRMWARE.stat().st_size!=24:
        raise RuntimeError("Synthetic ARM7 firmware bytes not admitted")
    negative=qtest_run(True)
    positive=qtest_run(False)
    bad=(negative["readback_words"]==["0x0"] and
         not negative["translated_bpmp_entry_pc_seen"])
    # Cross-run stopped-CPU negative establishes initial zero independently;
    # a fast BPMP may store the marker before our first running-CPU read.
    good=(positive["translated_bpmp_entry_pc_seen"] and
          positive["readback_words"][-1]==hex(VALUE))
    if not bad or not good:
        raise RuntimeError("BPMP translated block vs actual guest memory differential unqualified, neg=%s pos=%s"%(negative,positive))
    manifest=maf_local()
    result={
        "schema":"cre.jfl.bpmp-instruction-vantage/1",
        "fidelity":"F2_TCG_BPMP_TRANSLATION_BLOCK_PLUS_QTEST_MEMORY_EFFECT",
        "qemu_sha256":PIN_QEMU,"firmware_sha256":PIN_FW,
        "source_commit":FW_SOURCE_COMMIT,
        "maf_firmware_artifact":{"kind":"content-manifest","digest":manifest,
             "approved":False,"selected":False},
        "observation_planes":["qemu-arm7-tcg-guest-instruction-block","external-qtest-guest-memory"],
        "time_domain":"TCG translation events and ordered QTest; no CPU-cycle clock",
        "negative_stopped_cpu":negative,"positive_running_cpu":positive,
        "no_original_nvidia_firmware":True,
        "no_physical_jetson":True,"no_proprietary_secrets":True,
        "no_hardware_timing_claim":True,
        "pass":True
    }
    (OUT/"bpmp-vantage.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({"pass":True,"fidelity":result["fidelity"],
          "bpmp_pc_seen":positive["translated_bpmp_entry_pc_seen"],
          "stopped_pc_absent":not negative["translated_bpmp_entry_pc_seen"],
          "memory_effect":positive["readback_words"][-1],
          "maf_firmware_content_manifest":manifest},indent=2))
if __name__=="__main__":
    main()
