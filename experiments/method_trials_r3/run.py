#!/usr/bin/env python3
"""R3: independent-component transfer rep using only public catalog fixtures.

The reference is the existing runner-template validator; the derived variant
adds narrow runtime-shape and lineage guards. Neither source nor catalog nor
the existing test suite is modified in the repository.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
from time import perf_counter

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "scripts/runner_runtime_template_contract.py"
TESTS = ROOT / "tests/test_runner_runtime_template_contract.py"
CATALOG = ROOT / "config/runner-runtime-templates.json"
BASE_BLOBS = {
    "scripts/runner_runtime_template_contract.py": "4d328b79249991e568a22e8d467f4888a6d0622d",
    "tests/test_runner_runtime_template_contract.py": "c9a725b09f19217b538a1a4f6231f6e1870029b5",
    "config/runner-runtime-templates.json": "56236f643c12783bf6973be71835881b44cdd2c1",
}

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def splice(text, old, new, marker):
    if text.count(old) != 1:
        raise RuntimeError("PATCH_SITE_NOT_UNIQUE:" + marker)
    return text.replace(old, new, 1)

def derive(source):
    text = source.decode("utf-8")
    text = splice(text, "from typing import Any\n", "from typing import Any\nimport re\n", "regex-import")
    text = splice(text,
        "def validate(doc: dict[str, Any]) -> None:\n",
        "def validate(doc: dict[str, Any]) -> None:\n"
        "    if not isinstance(doc, dict):\n"
        "        raise ContractError('catalog root must be an object')\n", "root")
    text = splice(text,
        "    for name, row in refs.items():\n",
        "    for name, row in refs.items():\n"
        "        if not isinstance(row, dict):\n"
        "            raise ContractError(f'{name}: reference row must be an object')\n", "reference")
    text = splice(text,
        "    for name, row in candidates.items():\n",
        "    for name, row in candidates.items():\n"
        "        if not isinstance(row, dict):\n"
        "            raise ContractError(f'{name}: candidate row must be an object')\n", "candidate")
    text = splice(text,
        "            ref = row.get(\"reference\")\n"
        "            if ref not in refs:\n"
        "                raise ContractError(f\"{name}: unknown GHA reference {ref!r}\")\n",
        "            ref = row.get(\"reference\")\n"
        "            if ref not in refs:\n"
        "                raise ContractError(f\"{name}: unknown GHA reference {ref!r}\")\n"
        "            arch = re.search(r'(?:^|-)(x64|arm64)(?:-|$)', name)\n"
        "            if arch and arch.group(1) != refs[ref]['architecture']:\n"
        "                raise ContractError(f'{name}: incompatible reference architecture')\n", "ref-arch")
    text = splice(text,
        "        if candidates[base].get(\"classification\") == \"SOVEREIGN_ENHANCED\":\n"
        "            raise ContractError(f\"{name}: enhanced-on-enhanced inheritance is prohibited\")\n",
        "        if candidates[base].get(\"classification\") == \"SOVEREIGN_ENHANCED\":\n"
        "            raise ContractError(f\"{name}: enhanced-on-enhanced inheritance is prohibited\")\n"
        "        base_row = candidates[base]\n"
        "        if candidates[name]['host_class'] != base_row['host_class']:\n"
        "            raise ContractError(f'{name}: cross-host inheritance prohibited')\n"
        "        arch = re.search(r'(?:^|-)(x64|arm64)(?:-|$)', name)\n"
        "        if arch and arch.group(1) != refs[base_row['reference']]['architecture']:\n"
        "            raise ContractError(f'{name}: cross-architecture inheritance prohibited')\n", "enhanced-lineage")
    text = splice(text,
        "    if not isinstance(rungs, dict) or list(rungs) != [f\"T{i}\" for i in range(9)]:\n"
        "        raise ContractError(\"acceptance_rungs must contain ordered T0..T8\")\n",
        "    if not isinstance(rungs, dict) or list(rungs) != [f\"T{i}\" for i in range(9)]:\n"
        "        raise ContractError(\"acceptance_rungs must contain ordered T0..T8\")\n"
        "    if not all(isinstance(value, str) and value.strip() for value in rungs.values()):\n"
        "        raise ContractError('acceptance rung descriptions must be nonempty text')\n", "rung-content")
    compile(text, "<derived-candidate>", "exec")
    return text.encode("utf-8")

def make_cases(catalog):
    # This corpus is derived from declared policy + shape semantics, not an
    # injected mutation set. It is exploratory cross-component evidence.
    cases = [("intact-reference", True, copy.deepcopy(catalog))]
    def bad(name, fn):
        doc = copy.deepcopy(catalog)
        fn(doc)
        cases.append((name, False, doc))
    cases.extend([
        ("root-null", False, None),
        ("root-array", False, []),
    ])
    bad("reference-row-null", lambda d: d["gha_reference_classes"].__setitem__("ubuntu-24.04", None))
    bad("candidate-row-array", lambda d: d["sovereign_template_candidates"].__setitem__("truenas-linux-x64-nvidia-gpu", []))
    bad("cross-host-base", lambda d: d["sovereign_template_candidates"]["truenas-linux-x64-nvidia-gpu"].__setitem__("compatible_base", "bigmac-ubuntu-24.04-arm64"))
    bad("cross-arch-compatible", lambda d: d["sovereign_template_candidates"]["truenas-ubuntu-24.04-x64"].__setitem__("reference", "ubuntu-24.04-arm"))
    def cross_arch_enhanced(doc):
        base = copy.deepcopy(doc["sovereign_template_candidates"]["truenas-ubuntu-24.04-x64"])
        base["reference"] = "ubuntu-24.04-arm"
        doc["sovereign_template_candidates"]["truenas-ubuntu-24.04-arm64"] = base
        doc["sovereign_template_candidates"]["truenas-linux-x64-nvidia-gpu"]["compatible_base"] = "truenas-ubuntu-24.04-arm64"
    bad("cross-arch-enhanced", cross_arch_enhanced)
    bad("empty-rung-value", lambda d: d["acceptance_rungs"].__setitem__("T4", ""))
    bad("null-rung-value", lambda d: d["acceptance_rungs"].__setitem__("T4", None))
    bad("false-policy", lambda d: d["policy"].__setitem__("cross_architecture_inheritance_prohibited", False))
    bad("duplicate-local-oracle", lambda d: d["sovereign_template_candidates"]["truenas-linux-x64-nvidia-gpu"]["required_local_oracles"].append(d["sovereign_template_candidates"]["truenas-linux-x64-nvidia-gpu"]["required_local_oracles"][0]))
    bad("unknown-base", lambda d: d["sovereign_template_candidates"]["truenas-linux-x64-nvidia-gpu"].__setitem__("compatible_base", "missing"))
    bad("enhanced-on-enhanced", lambda d: d["sovereign_template_candidates"]["truenas-linux-x64-nvidia-gpu"].__setitem__("compatible_base", "truenas-linux-x64-high-throughput"))
    bad("unknown-reference", lambda d: d["sovereign_template_candidates"]["truenas-ubuntu-24.04-x64"].__setitem__("reference", "missing"))
    bad("invalid-asset-digest", lambda d: d["runner_agent_reference"]["assets"]["linux-x64"].__setitem__("sha256", "z"*64))
    bad("missing-reference-class", lambda d: d["gha_reference_classes"].pop("ubuntu-24.04"))
    bad("missing-agent-asset", lambda d: d["runner_agent_reference"]["assets"].pop("linux-x64"))
    return cases

def load(subject, root):
    name = "runner_contract_trial_" + digest(subject.read_bytes())[:8]
    spec = importlib.util.spec_from_file_location(name, subject)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module

def run_probes(module, cases):
    result = []
    for case_id, should_accept, doc in cases:
        try:
            module.validate(doc)
            observed, reason = "ACCEPT", None
        except module.ContractError as exc:
            observed, reason = "DENY", type(exc).__name__
        except Exception as exc:
            observed, reason = "ERROR", type(exc).__name__
        expect = "ACCEPT" if should_accept else "DENY"
        result.append({"id": case_id, "expected": expect, "observed": observed,
                       "pass": expect == observed, "reason": reason})
    return result

def original_suite(source, run_dir):
    (run_dir / "scripts").mkdir(parents=True)
    (run_dir / "tests").mkdir()
    (run_dir / "config").mkdir()
    (run_dir / "scripts/runner_runtime_template_contract.py").write_bytes(source)
    shutil.copyfile(TESTS, run_dir / "tests/test_runner_runtime_template_contract.py")
    shutil.copyfile(CATALOG, run_dir / "config/runner-runtime-templates.json")
    cp = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests",
                         "-p", "test_runner_runtime_template_contract.py", "-v"],
                        cwd=run_dir, text=True, capture_output=True, timeout=30)
    import re
    match = re.search(r"Ran (\d+) tests?", cp.stderr)
    count = int(match.group(1)) if match else 0
    return {"passed": cp.returncode == 0 and count >= 10,
            "tests_run": count, "returncode": cp.returncode,
            "stderr_tail": cp.stderr[-300:] if cp.returncode else None}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=".method-trials/r3-receipt.json")
    a = parser.parse_args()
    for path, pinned in BASE_BLOBS.items():
        cp = subprocess.run(["git", "hash-object", path], cwd=ROOT, capture_output=True,
                            text=True, check=True)
        if cp.stdout.strip() != pinned:
            raise RuntimeError("PINNED_COMPONENT_DRIFT:" + path)
    original = SRC.read_bytes()
    candidate = derive(original)
    catalog = json.loads(CATALOG.read_text())
    cases = make_cases(catalog)
    t0 = perf_counter()
    with tempfile.TemporaryDirectory() as temp:
        base_dir = Path(temp) / "base"
        cand_dir = Path(temp) / "candidate"
        suites = {"base": original_suite(original, base_dir),
                  "candidate": original_suite(candidate, cand_dir)}
        before = run_probes(load(base_dir/"scripts/runner_runtime_template_contract.py", ROOT), cases)
        after = run_probes(load(cand_dir/"scripts/runner_runtime_template_contract.py", ROOT), cases)
    named_before = {r["id"]:r for r in before}
    named_after = {r["id"]:r for r in after}
    discoveries = [r["id"] for r in before if not r["pass"] and named_after[r["id"]]["pass"]]
    all_pass = (suites["base"]["passed"] and suites["candidate"]["passed"]
                and len(before) == len(after) == len(cases)
                and all(x["pass"] for x in after)
                and named_before["intact-reference"]["pass"]
                and len(discoveries) > 0)
    receipt = {"schema": "method-transfer-runner-catalog/v1",
               "classification": "EXECUTED_PASSED" if all_pass else "EXECUTED_FAILED",
               "scope": "PUBLIC_SYNTHETIC_RUNNER_CATALOG_ONLY",
               "baseline_component_sha256": digest(original),
               "derived_candidate_sha256": digest(candidate),
               "catalog_sha256": digest(CATALOG.read_bytes()),
               "existing_test_sha256": digest(TESTS.read_bytes()),
               "checkout": subprocess.check_output(["git","rev-parse","HEAD"], cwd=ROOT,text=True).strip(),
               "environment": {"python": sys.version, "platform": platform.platform(),
                               "runner":os.getenv("ImageOS"), "run_id":os.getenv("GITHUB_RUN_ID")},
               "existing_suites": suites,
               "results": {"reference":before,"derived":after},
               "summary": {"probes":len(cases),
                           "baseline_conformant":sum(x["pass"] for x in before),
                           "derived_conformant":sum(x["pass"] for x in after),
                           "found_contract_gaps": discoveries,
                           "baseline_crashes": [x["id"] for x in before if x["observed"]=="ERROR"],
                           "expected_reference_accept":named_before["intact-reference"]["observed"]=="ACCEPT",
                           "comparison_admissible":suites["base"]["passed"] and suites["candidate"]["passed"] and named_before["intact-reference"]["pass"]},
               "elapsed_seconds": perf_counter()-t0,
               "limits": ["One preselected second component; policy-oracle interpretation remains reviewable.",
                          "Candidate developed after reading source; not a blinded trial.",
                          "No production behavior, hardware, provider or GHA runner-placement qualification.",
                          "Cross-architecture detection is based on explicit architecture tokens in current catalog names."]}
    }
    out=Path(a.out); out.parent.mkdir(parents=True,exist_ok=True)
    raw=json.dumps(receipt,sort_keys=True,indent=2)+"\n"
    out.write_text(raw)
    print("METHOD_TRANSFER_RECEIPT "+json.dumps(receipt,sort_keys=True,separators=(",",":")))
    print("RECEIPT_SHA256 "+digest(raw.encode()))
    return 0 if all_pass else 1

if __name__=="__main__":
    raise SystemExit(main())
