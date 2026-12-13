#!/usr/bin/env python3
"""B0-E2B2 exact-commit public Eureka root native CPP/DTC closure preflight.

Reconstruct public Meta kernel *source* dependency closure in a bounded sparse,
filtered Git checkout. Does not use any Quest retail firmware/physical device,
nor qualify production boot, board revision, DMA, GPU or proprietary services.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time

COMMIT="dbc2bc83a2b673f5d1c24ee9dadb0cd708ffda3f"
REMOTE="https://github.com/facebookincubator/oculus-linux-kernel.git"
ROOT="arch/arm64/boot/dts/oculus/eureka/eureka.dts"
BASE="arch/arm64/boot/dts/oculus/eureka/eureka-base.dtsi"
ANORAK="arch/arm64/boot/dts/oculus/anorak-oculus-base.dtsi"
DISPLAY="arch/arm64/boot/dts/oculus/anorak-oculus-display.dtsi"
LOCK={
 ROOT:"757975949fae9d5e9a4c65016d0d5fdecc1e0cf9",
 BASE:"970ecbf8e5cfaf888cc84677a07e226c3ecc2d01",
 ANORAK:"eadc74e0014fe27212ed358ec5cf262494b8ed74",
 DISPLAY:"1d43391618635512c5e75bde80d410edbd03e3d4",
}
SCHEMA="quest3.eureka.full-root-closure/1"
SCOPE="exact-public-meta-root-source-compiler-only"
MAX_SOURCE_BYTES=600*1024*1024
MAX_PREPROCESSED=40*1024*1024
MAX_DTB=8*1024*1024

def require(ok,why):
    if not ok: raise ValueError(why)
def blob(b):
    return hashlib.sha1(("blob %d\0"%len(b)).encode()+b).hexdigest()
def digest(b):
    return hashlib.sha256(b).hexdigest()

def verified_locks(paths,expected=None):
    if expected is None: expected=LOCK
    require(set(paths)==set(expected),"wrong immutable root/input custody envelope")
    for path in sorted(expected):
        require(isinstance(paths[path],bytes) and blob(paths[path])==expected[path],
                "original Git blob identity failed: "+path)
    return True

def selftest():
    original={path:(path+"\n").encode() for path in LOCK}
    known={path:blob(data) for path,data in original.items()}
    assert verified_locks(original,known)
    bad=0
    for p in sorted(original):
        mutated=dict(original);mutated[p]=mutated[p]+b"!"
        try:verified_locks(mutated,known)
        except ValueError:bad+=1
        else:raise AssertionError("altered locked source passed")
    for path in sorted(original):
        mutated=dict(original);mutated.pop(path)
        try:verified_locks(mutated,known)
        except ValueError:bad+=1
        else:raise AssertionError("missing source passed")
    mutated=dict(original);mutated["extra-target.bin"]=b"x"
    try:verified_locks(mutated,known)
    except ValueError:bad+=1
    else:raise AssertionError("unexpected source passed")
    assert bad==9
    print("B0E2B2_ROOT_LOCK_ORACLE:PASS one positive/9 failures")

def command(args,cwd=None,timeout=60,env=None):
    p=subprocess.run(args,cwd=cwd,env=env,capture_output=True,timeout=timeout)
    if p.returncode:
        raise RuntimeError("command failed "+str(args[:8])+": "+
                           p.stderr.decode("utf-8","replace")[-3500:])
    return p.stdout

def size_bytes(root):
    count=0
    for directory, _, filenames in os.walk(root):
        for name in filenames:
            p=Path(directory)/name
            if p.is_file(): count+=p.stat().st_size
            if count > MAX_SOURCE_BYTES: return count
    return count

def native(out):
    require(not out.exists(),"refuse to overwrite evidence")
    out.mkdir(parents=True,mode=0o700)
    try:
        # Exact git commit and public source only. Avoid GitHub unauthenticated
        # REST tree API (previous 403), and cap a potentially huge kernel tree.
        with tempfile.TemporaryDirectory(prefix="quest3-e2b2-public-") as dirname:
            source=Path(dirname)/"linux-source"
            source.mkdir()
            env={**os.environ,"GIT_TERMINAL_PROMPT":"0","GIT_LFS_SKIP_SMUDGE":"1"}
            command(["git","init","-q"],cwd=source,timeout=20,env=env)
            command(["git","remote","add","origin",REMOTE],cwd=source,timeout=20,env=env)
            fetch_cmd=["git","-c","protocol.version=2","-c","fetch.fsckobjects=true",
                       "fetch","--quiet","--filter=blob:none","--depth=1","origin",COMMIT]
            command(fetch_cmd,cwd=source,timeout=240,env=env)
            command(["git","sparse-checkout","init","--cone"],cwd=source,timeout=20,env=env)
            command(["git","sparse-checkout","set","arch/arm64/boot/dts/oculus",
                     "arch/arm64/boot/dts/vendor","include/dt-bindings"],cwd=source,timeout=45,env=env)
            command(["git","checkout","-q","--detach","FETCH_HEAD"],cwd=source,
                    timeout=240,env=env)
            checked=command(["git","rev-parse","HEAD"],cwd=source).decode().strip()
            require(checked==COMMIT,"immutably pinned Linux source commit changed")
            source_bytes=size_bytes(source)
            require(source_bytes <= MAX_SOURCE_BYTES,
                    "sparse source exceeds resource ceiling")
            raw={}
            for path,sha in LOCK.items():
                p=source/path
                require(p.is_file(),"required original source not hydrated: "+path)
                data=p.read_bytes()
                raw[path]=data
                gitsha=command(["git","rev-parse","HEAD:"+path],cwd=source).decode().strip()
                require(gitsha==sha,"Git tree path identity differs from locked original")
            verified_locks(raw)
            # The pinned Git tree includes QCOM's DMA heap binding. Make
            # sparse checkout omission explicit, and recover only the exact
            # immutable upstream blob. No replacement/stub/portability shim.
            dma_binding="include/dt-bindings/arm/msm/qcom_dma_heap_dt_constants.h"
            dma_blob="eaa1e5dbaf2b95a5c69fe8a587e60676e1843805"
            in_git=command(["git","rev-parse","HEAD:"+dma_binding],
                           cwd=source).decode().strip()
            require(in_git==dma_blob,"upstream DMA binding Git identity changed")
            dma_path=source/dma_binding
            originally_hydrated=dma_path.is_file()
            if originally_hydrated:
                dma_bytes=dma_path.read_bytes()
            else:
                dma_bytes=command(["git","show","HEAD:"+dma_binding],
                                  cwd=source,timeout=30)
                require(blob(dma_bytes)==dma_blob,
                        "hydrated DMA binding does not match exact original blob")
                dma_path.parent.mkdir(parents=True,exist_ok=True)
                dma_path.write_bytes(dma_bytes)
            require(blob(dma_bytes)==dma_blob,"DMA original source SHA mismatched")
            (out/"dma-binding-hydration.json").write_text(json.dumps({
                "path":dma_binding,"original_git_blob_sha1":dma_blob,
                "original_sha256":digest(dma_bytes),
                "was_present_after_sparse_checkout":originally_hydrated,
                "content_source":"immutable HEAD git blob"},sort_keys=True,indent=2)+"\n")
            (out/"original-lock.json").write_text(json.dumps({
                "official_source_commit":COMMIT,
                "original_git_blob_sha1":LOCK,
                "original_sha256":{k:digest(v) for k,v in raw.items()},
                "hydrated_source_bytes":source_bytes},sort_keys=True,indent=2)+"\n")
            for name,data in raw.items():
                (out/Path(name).name).write_bytes(data)
            # Kbuild DTS CPP equivalent: include the entire pinned oculus tree
            # and canonical dt-bindings, with no synthetic replacement labels.
            inc1=str(source/"include")
            inc2=str(source/"arch/arm64/boot/dts/oculus")
            inc3=str(source/"arch/arm64/boot/dts")
            input_path=str(source/ROOT)
            pp=out/"eureka-fully-preprocessed.dts"
            cpp_args=["cpp","-P","-nostdinc","-undef","-D__DTS__",
                      "-I",inc1,"-I",inc2,"-I",inc3,
                      "-x","assembler-with-cpp",input_path]
            processed=command(cpp_args,timeout=90)
            require(0<len(processed)<=MAX_PREPROCESSED,
                    "effective cpp root source unbounded or empty")
            pp.write_bytes(processed)
            # Preserve structural evidence from the original CPP dependency
            # graph, not guesses about how #include paths resolve.
            deps=command(["cpp","-M","-nostdinc","-undef","-D__DTS__",
                          "-I",inc1,"-I",inc2,"-I",inc3,
                          "-x","assembler-with-cpp",input_path],timeout=45)
            deps_text=deps.decode("utf-8","replace")
            (out/"cpp-dependencies.txt").write_text(deps_text)
            # -M output uses escaped spaces/newlines; all current public paths
            # here have simple names. Record actual sha for returned filenames.
            dependency_paths=[]
            for token in deps_text.replace("\\\n"," ").replace("\\ "," ").split():
                if token.endswith(":"): continue
                q=Path(token)
                if q.is_file() and (q==source or source in q.parents):
                    dependency_paths.append(q)
            hashes={}
            for file in sorted(set(dependency_paths)):
                hashes[str(file.relative_to(source))]={
                    "git_blob_sha1":blob(file.read_bytes()),
                    "sha256":digest(file.read_bytes())}
            require(len(hashes)>=4,"incomplete transitive include closure")
            (out/"include-closure.json").write_text(json.dumps({
                "root":ROOT,"official_commit":COMMIT,
                "fully_resolved_cpp_dependency_count":len(hashes),
                "dependencies":hashes
            },indent=2,sort_keys=True)+"\n")
            dtb=out/"eureka-source-root.dtb"
            command(["dtc","-@","-I","dts","-O","dtb","-i",inc2,
                     "-o",str(dtb),str(pp)],timeout=90)
            compiled=dtb.read_bytes()
            require(120<=len(compiled)<=MAX_DTB and
                    compiled[:4]==bytes.fromhex("d00dfeed") and
                    struct.unpack_from(">I",compiled,4)[0]==len(compiled),
                    "compiled root FDT header/size mismatch")
            model=command(["fdtget","-t","s",str(dtb),"/","model"]).decode().strip()
            compatible=command(["fdtget","-t","s",str(dtb),"/","compatible"]).decode().split()
            board=[int(v,16) for v in command([
                "fdtget","-t","x",str(dtb),"/","qcom,board-id"]).decode().split()]
            require(model=="Eureka" and compatible==["qcom,anorak","oculus,eureka"] and
                    board==[0x40,0],"compiled root identity mismatches original source")
            (out/"eureka-source-root.decompiled.dts").write_bytes(
                command(["dtc","-I","dtb","-O","dts",str(dtb)],timeout=45))
            manifest={
                "schema":SCHEMA,"status":"EXECUTED_PASSED","scope":SCOPE,
                "source_commit":COMMIT,"root_git_blob":LOCK[ROOT],
                "root_sha256":digest(raw[ROOT]),"base_git_blob":LOCK[BASE],
                "cpp_sha256":digest(processed),
                "dependencies":len(hashes),"native_root_dtb_sha256":digest(compiled),
                "native_dtb_bytes":len(compiled),
                "root_model":model,"root_compatible":compatible,"root_board_id":board,
                "sparse_hydrated_source_bytes":source_bytes,
                "limits":["source-derived DTB not production DTB",
                          "no applied variant or production selection",
                          "no native QEMU Eureka hardware/memory model",
                          "no original Horizon OS/firmware, secure services or physical HIL",
                          "no proof of IRQ/IOMMU/GPU/clock/reset fidelity"]}
            (out/"receipt.json").write_text(json.dumps(manifest,sort_keys=True,indent=2)+"\n")
            print("B0E2B2_FULL_ROOT_NATIVE_DTC:PASS")
            print(json.dumps({k:manifest[k] for k in (
                "dependencies","native_dtb_bytes","native_root_dtb_sha256",
                "sparse_hydrated_source_bytes")},sort_keys=True))
    except Exception as exc:
        (out/"first-failure.json").write_text(json.dumps({
            "status":"NOT_ACCEPTED","kind":type(exc).__name__,
            "detail":str(exc)[:3000]},sort_keys=True,indent=2)+"\n")
        raise

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("selftest","native"))
    p.add_argument("--out",type=Path,default=Path("out/quest3-b0e2b2"))
    args=p.parse_args()
    if args.mode=="selftest":selftest()
    else:native(args.out)
