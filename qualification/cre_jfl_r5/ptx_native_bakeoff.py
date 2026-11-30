#!/usr/bin/env python3
"""Bounded PTX -> LLVM -> CPU native-execution test of a public source donor.

No vendor GPU, CUDA driver, proprietary firmware or GPU hardware semantics.
"""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys

PIN = "cceaf08d7111c5dcb9089cd84125ba6daaf45ebf"
def sha(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()

def run(args,timeout=180):
    return subprocess.run(args,text=True,capture_output=True,timeout=timeout)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--donor",required=True)
    p.add_argument("--build",required=True)
    p.add_argument("--out",required=True)
    a=p.parse_args()
    root=pathlib.Path(a.donor)
    build=pathlib.Path(a.build)
    out=pathlib.Path(a.out)
    out.mkdir(parents=True,exist_ok=True)
    revision=run(["git","-C",str(root),"rev-parse","HEAD"])
    if revision.returncode or revision.stdout.strip()!=PIN:
        raise RuntimeError("Unpinned candidate revision")
    ptx=root/"software/rouge-compiler/tests/kernels/vadd.ptx"
    if not ptx.is_file() or not (root/"LICENSE").is_file():
        raise RuntimeError("Missing public source/attribution")
    native=run(["ctest","--test-dir",str(build),"-R","^aot_native_",
                "--output-on-failure","--timeout","45","-j","2"],timeout=210)
    (out/"ctest-native.txt").write_text(native.stdout+"\n"+native.stderr)
    print("CTEST_DIAGNOSTIC rc=%d stdout=%r stderr=%r"%(native.returncode,native.stdout[-6000:],native.stderr[-2500:]))
    # Modern CTest summarizes success as "100% tests passed out of N".
    # Earlier versions include ", 0 tests failed"; accept both but require
    # observed per-test PASS records so a vacuous success never qualifies.
    counts=re.search(r"100% tests passed(?:, 0 tests failed)? out of (\d+)",native.stdout)
    observed_passes=len(re.findall(r"\bTest\s+#\d+:\s+aot_native_\S+\s+\.+\s+Passed",native.stdout))
    if counts:
        passed_percent, failed, total=100,0,int(counts.group(1))
    else:
        passed_percent, failed, total=-1,-1,0
    print("CTEST_COUNTS total=%d observed_native_passes=%d returncode=%d"%(total,observed_passes,native.returncode))
    translated=run([str(build/"ptx2ir"),str(ptx),str(out/"vadd.ll")])
    (out/"translator-stdout.txt").write_text(translated.stdout+"\n"+translated.stderr)
    compiled=run(["clang","-O2","-c",str(out/"vadd.ll"),"-o",str(out/"vadd.o")]) if translated.returncode==0 else None
    if compiled:
        (out/"clang-stdout.txt").write_text(compiled.stdout+"\n"+compiled.stderr)
    bad=out/"invalid.ptx"
    bad.write_text("This is deliberately not valid PTX.\n!@\n")
    refused=run([str(build/"ptx2ir"),str(bad),str(out/"invalid.ll")])
    (out/"invalid-stdout.txt").write_text(refused.stdout+"\n"+refused.stderr)
    native_pass=native.returncode==0 and passed_percent==100 and failed==0 and total>=3 and observed_passes==total
    compile_pass=translated.returncode==0 and compiled is not None and compiled.returncode==0 and (out/"vadd.o").is_file()
    negative_pass=refused.returncode!=0
    result={
        "schema":"cre.jfl.ptx-cpu-bakeoff/1",
        "donor":"MrModelOS/ROUGE-V",
        "revision":PIN,"source_ptx_sha256":sha(ptx),
        "license_sha256":sha(root/"LICENSE"),
        "aot_native_test_total":total,
        "aot_native_pass_percent":passed_percent,
        "aot_native_fail":failed,
        "aot_native_returncode":native.returncode,
        "aot_native_pass":native_pass,
        "translation_returncode":translated.returncode,
        "clang_object_returncode":compiled.returncode if compiled else None,
        "compile_pass":compile_pass,
        "invalid_ptx_refused":negative_pass,
        "invalid_ptx_returncode":refused.returncode,
        "object_sha256":sha(out/"vadd.o") if compile_pass else None,
        "fidelity":"F3_CPU_PTX_SUBSET_BENCHMARK" if native_pass and compile_pass and negative_pass else "F0_OR_FAILED_SUBSET_BAKEOFF",
        "gpu_isa_executed":False,"nvidia_silicon_emulated":False,
        "cuda_driver_required":False,"proprietary_firmware_used":False,
        "pass":native_pass and compile_pass and negative_pass,
        "limitations":"Selected PTX subset AOT host CPU tests only; not whole CUDA API or Maxwell/Pascal/Volta GPU command/ISA compatibility."
    }
    (out/"verdict.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in (
        "donor","revision","aot_native_test_total","aot_native_pass_percent",
        "aot_native_fail","compile_pass","invalid_ptx_refused","fidelity","pass")},indent=2))
    if not result["pass"]:sys.exit(1)

if __name__=="__main__":
    main()
