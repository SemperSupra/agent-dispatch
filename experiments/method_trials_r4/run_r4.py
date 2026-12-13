#!/usr/bin/env python3
"""R4: post-R3 falsification against runner asset identity boundaries.

These probes were designed after R3 and must not be counted as held-out
validation of R3's methods. Existing source/catalog/tests remain unchanged.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'method_trials_r3'))
import run as r3

def harden_asset_identity(source):
    text = source.decode("utf-8")
    text = r3.splice(text,
        '        if not isinstance(filename, str) or "2.337.0" not in filename:\n'
        '            raise ContractError(f"{platform_arch}: runner filename drifted")\n',
        '        family, arch = platform_arch.split("-", 1)\n'
        '        stem = {"linux": "linux", "macos": "osx", "windows": "win"}[family]\n'
        '        suffix = "zip" if family == "windows" else "tar.gz"\n'
        '        expected_name = f"actions-runner-{stem}-{arch}-2.337.0.{suffix}"\n'
        '        if filename != expected_name:\n'
        '            raise ContractError(f"{platform_arch}: runner filename drifted")\n',
        "asset-filename")
    text = r3.splice(text,
        '    if not isinstance(oci_digest, str) or not oci_digest.startswith("sha256:") or len(oci_digest) != 71:\n'
        '        raise ContractError("Linux x64 runner OCI digest invalid")\n',
        '    if not isinstance(oci_digest, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", oci_digest) is None:\n'
        '        raise ContractError("Linux x64 runner OCI digest invalid")\n',
        "oci-hex")
    compile(text, "<r4-asset-identity>", "exec")
    return text.encode("utf-8")

def new_cases(doc):
    cases=[("r4/intact-reference", True, copy.deepcopy(doc))]
    def bad(name, mutation):
        item=copy.deepcopy(doc)
        mutation(item)
        cases.append(("r4/"+name,False,item))
    bad("cross-architecture-asset-swap", lambda d:
        d["runner_agent_reference"]["assets"]["linux-x64"].__setitem__(
            "filename",d["runner_agent_reference"]["assets"]["linux-arm64"]["filename"]))
    bad("cross-platform-asset-swap", lambda d:
        d["runner_agent_reference"]["assets"]["windows-x64"].__setitem__(
            "filename",d["runner_agent_reference"]["assets"]["linux-x64"]["filename"]))
    bad("arbitrary-version-substring", lambda d:
        d["runner_agent_reference"]["assets"]["macos-x64"].__setitem__(
            "filename", "unreviewed-2.337.0-garbage"))
    bad("oci-digest-nonhex", lambda d:
        d["runner_agent_reference"]["linux_x64_oci"].__setitem__("digest","sha256:"+"z"*64))
    return cases

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--out",default=".method-trials/r4-receipt.json")
    args=parser.parse_args()
    for path,sha in r3.BASE_BLOBS.items():
        cp=subprocess.run(["git","hash-object",path],cwd=r3.ROOT,
                         text=True,capture_output=True,check=True)
        if cp.stdout.strip()!=sha: raise RuntimeError("PINNED_COMPONENT_DRIFT:"+path)
    source=r3.SRC.read_bytes()
    r3_source=r3.derive(source)
    r4_source=harden_asset_identity(r3_source)
    catalog=json.loads(r3.CATALOG.read_text())
    cases=r3.make_cases(catalog)+new_cases(catalog)
    with tempfile.TemporaryDirectory() as t:
        temp=Path(t)
        dirs=[temp/name for name in ("original","r3","r4")]
        variants=[source,r3_source,r4_source]
        suites=[r3.original_suite(b,d) for b,d in zip(variants,dirs)]
        rows=[r3.run_probes(r3.load(d/"scripts/runner_runtime_template_contract.py",r3.ROOT),cases) for d in dirs]
    groups={}
    for name,row in zip(("original","r3_guard","r4_guard"),rows):
        groups[name]={"passes":sum(item["pass"] for item in row),
                     "failure_ids":[item["id"] for item in row if not item["pass"]],
                     "errors":[item["id"] for item in row if item["observed"]=="ERROR"],
                     "new_probe_passes":sum(item["pass"] for item in row if item["id"].startswith("r4/")),
                     "existing_suite":suites[("original","r3_guard","r4_guard").index(name)]}
    valid=all(s["passed"] for s in suites) and len(cases)==23
    success=valid and all(i["pass"] for i in rows[2]) and groups["r3_guard"]["new_probe_passes"]==1
    receipt={"schema":"method-transfer-asset-identity-r4/v1",
             "classification":"EXECUTED_PASSED" if success else "EXECUTED_FAILED",
             "source_original_sha256":r3.digest(source),
             "source_r3_sha256":r3.digest(r3_source),
             "source_r4_sha256":r3.digest(r4_source),
             "catalog_sha256":r3.digest(r3.CATALOG.read_bytes()),
             "checkout":subprocess.check_output(["git","rev-parse","HEAD"],cwd=r3.ROOT,text=True).strip(),
             "environment":{"python":sys.version,"platform":platform.platform(),"image":os.getenv("ImageOS"),"run_id":os.getenv("GITHUB_RUN_ID")},
             "controls":{"all_original_suites_pass":valid,"intact_accepted_all":all(row[0]["pass"] and row[18]["pass"] for row in rows)},
             "summary":{"total_probes":len(cases),"new_probe_count":len(new_cases(catalog)),"groups":groups},
             "new_probes":[{"id":x["id"],"expected":x["expected"],
                            "original":rows[0][i+18]["observed"],"r3":rows[1][i+18]["observed"],
                            "r4":rows[2][i+18]["observed"]} for i,x in enumerate(rows[2][18:])],
             "limitations":["Post-result adversarial probes; not held-out efficacy.","Current known runner-asset naming convention is intentionally exact; future versions require new declarations.","No native runner binary or OCI digest contents fetched; string validation only.","No production change or runner placement admitted."]}
    out=Path(args.out);out.parent.mkdir(parents=True,exist_ok=True)
    raw=json.dumps(receipt,sort_keys=True,indent=2)+"\n";out.write_text(raw)
    print("R4_RECEIPT "+json.dumps(receipt,sort_keys=True,separators=(",",":")))
    print("R4_SHA256 "+hashlib.sha256(raw.encode()).hexdigest())
    return 0 if success else 1

if __name__=="__main__":
    raise SystemExit(main())
