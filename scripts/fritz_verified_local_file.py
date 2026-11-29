#!/usr/bin/env python3
"""Exact public-source replica -> Foundry identity -> offline QEMU local input.

No private source/Drive data, credentials, raw image, root, or raw harness
receipt is retained. The public archive is NOT vendor provenance or admission.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys

import fritz_qemu_user_probe as base
import fritz_cre_receipt as cre

SIZE = 42393600
SHA = "267ef427337d2141736ad6ed5d9389722a6a1234dd590bb7d4ebf11a00616c0d"
NAME = "FRITZ.Box_7590-08.25.image"
ORIGIN = "https://download.avm.de/fritzbox/fritzbox-7590/deutschland/fritz.os/"
ARCHIVE = "https://avm.ottertel.de/fritzbox/fritzbox-7590/deutschland/fritz.os/"
REVISION = "FRITZ!OS-8.25"
FOUNDRY = "2c047cc4d30674af7fdc5359b224de390b80ed17"
ADOPTER = "1ebabc683e8babb0f39818a0a3f4c0a9bf9e8e88"
VERIFIER = "1c9b90bd65aeb8a561a9009f83cccaee8e180825"
MANIFEST = "sha256:6c9131e856d7203953b8ae06e602837727d93063b4fd1f90e1db504dc71c587b"
SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent

class Refused(RuntimeError):
    pass

def require(ok, reason):
    if not ok:
        raise Refused(reason)

def call(args, timeout=420):
    return subprocess.run([str(x) for x in args], cwd=ROOT, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, check=False)

def read_json(path):
    require(path.is_file() and path.stat().st_size <= 1024*1024, "RECEIPT_UNAVAILABLE")
    return json.loads(path.read_text())

def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")

def git(root, *args):
    p = call(["git", "-C", root, *args], timeout=20)
    require(p.returncode == 0, "SOURCE_GIT_REFUSED")
    return p.stdout.decode("ascii").strip()

def declaration():
    # Entirely public-derived identity. Source transport and custody are
    # separate observations; this is not a private operational declaration.
    return {"schema_version":1, "logical_id":"firmware/avm/fritzbox-7590/de",
        "source":{"provider":"https","repository":ORIGIN},
        "access":{"mode":"restricted","provider_account_required":False,
            "terms_acceptance_required":False,"token_required":False,"dependent_acceptance":[]},
        "license_observation":{"observed_spdx_id":None,"evidence_refs":[ORIGIN]},
        "acquisition_policy":{"mode":"consumer-local-restricted","public_harvest":False,
            "public_redistribution":False,"public_package_publication":False},
        "local_identity":{"require_exact_upstream_revision":True,"digest_kind":"content-manifest",
            "hash_algorithm":"sha256","expected_revision":REVISION,
            "expected_files":[{"path":NAME,"size_bytes":SIZE,"sha256":SHA}]}}

def check_foundry(foundry):
    require(git(foundry,"rev-parse","HEAD")==FOUNDRY,"FOUNDRY_REVISION")
    require(git(foundry,"hash-object","tools/adopt_local_artifact.py")==ADOPTER,"ADOPTER_BLOB")
    require(git(foundry,"hash-object","tools/verify_local_adoption_receipt.py")==VERIFIER,"VERIFIER_BLOB")

def rehash(path):
    return base.verify_exact_file(path, expected_size=SIZE, expected_sha256=SHA)

def prepare(work, foundry, out):
    check_foundry(foundry)
    cache=work/"cache"
    cache.mkdir(parents=True,exist_ok=False)
    image=cache/NAME
    exact=base.acquire_exact(image,url=ARCHIVE+NAME,expected_size=SIZE,expected_sha256=SHA)
    require(exact=={"bytes":SIZE,"sha256":SHA},"ACQUISITION_IDENTITY")
    image.chmod(0o400)
    write_json(work/"declaration.json",declaration())
    out.update(acquisition="PUBLIC_ARCHIVE_FETCH_ONCE",bytes=SIZE,sha256=SHA)

def adopt(work, foundry, out):
    check_foundry(foundry)
    args=[sys.executable,foundry/"tools/adopt_local_artifact.py","--declaration",work/"declaration.json",
          "--directory",work/"cache","--source-revision",REVISION]
    first,second=work/"adopt1.json",work/"adopt2.json"
    for path in (first,second):
        r=call(args+["--output",path])
        require(r.returncode==0,"ADOPTION_FAILED")
    require(first.read_bytes()==second.read_bytes(),"ADOPTION_NOT_REPEATABLE")
    record=read_json(first)
    require(record["artifact_identity"]=={"kind":"content-manifest","digest":MANIFEST},"MANIFEST_MISMATCH")
    require(record["files"]==declaration()["local_identity"]["expected_files"],"ADOPTION_FILE_MISMATCH")
    require(record["redistribution"]=={"public_publish_allowed":False},"ADOPTION_RIGHTS")
    verify=[sys.executable,foundry/"tools/verify_local_adoption_receipt.py","--receipt",first,"--expected-digest"]
    r=call(verify+[MANIFEST])
    require(r.returncode==0,"VERIFICATION_FAILED")
    v=json.loads(r.stdout)
    require(v.get("result")=="RECEIPT_INTEGRITY_PASS_NOT_CACHE_BYTE_REHASH" and
        v.get("artifact_identity")==record["artifact_identity"],"VERIFICATION_RESULT")
    require(call(verify+["sha256:"+"0"*64]).returncode!=0,"WRONG_MANIFEST_ACCEPTED")
    out.update(foundryAdoption="PASS",contentManifest=MANIFEST,repeatReceiptIdentical=True,
               receiptIntegrity="PASS",wrongManifestRefused=True)

def emulation(work, foundry, out, host_ns, source):
    require(os.geteuid()!=0,"NONROOT_REQUIRED")
    require(re.fullmatch(r"[a-f0-9]{40}",source) is not None and git(ROOT,"rev-parse","HEAD")==source,"SOURCE_COMMIT")
    require(os.readlink("/proc/self/ns/net")!=host_ns,"NAMESPACE_NOT_ISOLATED")
    require({name for _,name in socket.if_nameindex()}=={"lo"},"EXTERNAL_INTERFACE_PRESENT")
    out["networkIsolation"]="DISPOSABLE_LOOPBACK_ONLY_NAMESPACE"
    image=work/"cache"/NAME
    initial=rehash(image)
    adopt(work,foundry,out)
    common=["--expected-size",str(SIZE),"--expected-sha256",SHA]
    # Two existing exact-source harnesses, local-file argument only.
    e0=work/"e0.json"
    r=call([sys.executable,SCRIPTS/"fritz_qemu_user_probe.py","--firmware-file",image,
           *common,"--work-dir",work/"e0-work","--receipt",e0])
    q=read_json(e0)
    require(r.returncode==0 and q.get("oracleSatisfied") is True and
        q.get("target",{}).get("kind")=="explicit-local-file","E0_E1_FAILED")
    require(q["target"].get("observedSha256")==SHA and q["target"].get("observedBytes")==SIZE,"E0_IDENTITY")
    e=q["e1"]
    require(e.get("exitCode")==0 and e.get("oracleSatisfied") is True,"E1_EXIT")
    require(e.get("candidate") in ("/bin/true","/usr/bin/true","/bin/busybox","/usr/bin/busybox"),"UNEXPECTED_CANDIDATE")
    require(e.get("candidateArgs") in ([],["true"]),"UNEXPECTED_ARGS")
    out["e0e1"]={"result":"PASS","guestExit":e["exitCode"],"candidate":e["candidate"],
        "cpuProfile":e["selectedCpuModel"],"rootCount":q["e0"]["squashfsRootCount"],
        "mipsElfCount":q["e0"]["elf"]["mipsElfCount"]}
    def overlay(path, label):
        report=work/(label+".json")
        w=work/(label+"-work")
        proc=call([sys.executable,SCRIPTS/"fritz_qemu_overlay.py","--firmware-file",path,
            *common,"--manifest","fixtures/fritz-overlays/observability-v1/manifest.json",
            "--work-dir",w,"--receipt",report])
        return proc.returncode, read_json(report), w
    rc, raw, _=overlay(image,"m1")
    require(rc==0,"M1_FAILED")
    projected=cre.project(raw,source,"THIRD_PARTY_ARCHIVE_CANDIDATE")
    require(projected["assessment"]["harnessOracle"]=="PASS","M1_PROJECTION")
    out["m1"]={"result":"PASS","guestExit":projected["observation"]["guestExitCode"],
        "cpuProfile":projected["observation"]["cpuProfile"],
        "stockFilesReplaced":False,"overlayManifestSha256":projected["overlayManifestSha256"]}
    # Sparse source-known zero fixture, not a modified copy of real firmware.
    wrong=work/"wrong.image"
    with wrong.open("xb") as f:
        f.truncate(SIZE)
    short=work/"short.image"
    short.write_bytes(b"source-known")
    symlink=work/"link.image"
    symlink.symlink_to(image)
    controls=[]
    for label,path,reason in [("same-size-wrong",wrong,"FirmwareDigestMismatch"),
        ("wrong-size",short,"FirmwareSizeMismatch"),("missing",work/"absent.image","FirmwareInputUnavailable"),
        ("symlink",symlink,"FirmwareInputRejected")]:
        rc,raw,w=overlay(path,"negative-"+label)
        negative=cre.project_failure(raw,source,"THIRD_PARTY_ARCHIVE_CANDIDATE")
        require(rc!=0 and negative["failure"]=={"stage":"download","reason":reason},"NEGATIVE_NOT_REFUSED")
        require(not (w/"original"/"firmware.image").exists() and not any((w/"roots").iterdir()),"NEGATIVE_REACHED_EXTRACTION")
        controls.append({"case":label,"result":"REFUSED","stage":"download","reason":reason})
    out["negativeControls"]=controls
    require(rehash(image)==initial,"SOURCE_MUTATED")
    out["sourceUnchanged"]=True

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase",choices=["prepare","emulate"])
    p.add_argument("--work",type=Path,required=True)
    p.add_argument("--foundry",type=Path,required=True)
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--source-sha",required=True)
    p.add_argument("--host-netns",default="")
    a=p.parse_args()
    result={"schema":"fritz.local-file-qualification/1","phase":a.phase,"result":"FAIL",
        "sourceCommit":a.source_sha,"foundryCommit":FOUNDRY,
        "sourceClass":"THIRD_PARTY_ARCHIVE_CANDIDATE","privateDriveRead":False,
        "vendorProvenance":"NOT_ESTABLISHED","productAdmission":False,
        "stockServiceExecution":"NOT_ESTABLISHED","nativeCRELiveSession":"NOT_CONNECTED",
        "physicalValidation":"NOT_RUN","routerMutationAuthority":"NONE"}
    try:
        if a.phase=="prepare":
            prepare(a.work,a.foundry,result)
        else:
            emulation(a.work,a.foundry,result,a.host_netns,a.source_sha)
        result["result"]="PASS"
    except Refused as e:
        result["failureReason"]=str(e)
    except Exception as e:
        result["failureClass"]=type(e).__name__
    write_json(a.report,result)
    print(json.dumps({"schema":result["schema"],"phase":a.phase,"result":result["result"]}))
    return 0 if result["result"]=="PASS" else 1

if __name__=="__main__":
    raise SystemExit(main())
