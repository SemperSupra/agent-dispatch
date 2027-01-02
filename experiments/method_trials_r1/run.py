#!/usr/bin/env python3
"""Bounded method trial on the existing public artifact-packet validator.

Replays the original test suite and a separately frozen generated suite against
the same single-site mutations. Reported detections are descriptive of this
fault set; case counts, seeds and reruns are not independent defect samples.
"""
from __future__ import annotations

import argparse
import contextlib
from datetime import datetime, timezone
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCE = ROOT / "scripts/provider_packet_contract.py"
TESTS = ROOT / "tests/test_provider_packet_contract.py"
SOURCE_SHA256 = "4050a615c9d2bb7e7e6e64883007f755034efb87d86a5e5000d7865dd2e941de"
TESTS_SHA256 = "b84790c944503c3b64342d1b73cf695ce8fba8b530aea605a53c6e8ad68e885b"


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def worker(kind, subject_dir, seed, suite_revision):
    """One isolated invocation; candidate observations cannot rewrite the suite."""
    if kind == "baseline":
        suite = load_module("packet_original_tests", subject_dir / "tests/test_provider_packet_contract.py")
        calls = {"top_level_calls": 0, "all_calls": 0}
        depth = [0]
        def count(function):
            def wrapped(*args, **kwargs):
                calls["all_calls"] += 1
                if depth[0] == 0:
                    calls["top_level_calls"] += 1
                depth[0] += 1
                try:
                    return function(*args, **kwargs)
                finally:
                    depth[0] -= 1
            return wrapped
        suite.m.parse = count(suite.m.parse)
        suite.m.verify = count(suite.m.verify)
        stream = io.StringIO()
        started = time.perf_counter()
        result = unittest.TextTestRunner(stream=stream, verbosity=0).run(
            unittest.defaultTestLoader.loadTestsFromModule(suite))
        return {"suite": "existing_examples", "tests_run": result.testsRun,
                "failures": len(result.failures), "errors": len(result.errors),
                "skipped": len(result.skipped), "passed": result.wasSuccessful(),
                "failure_ids": [str(case) for case, _ in result.failures + result.errors],
                "elapsed_seconds": time.perf_counter() - started, **calls}
    subject = load_module("packet_subject", subject_dir / "scripts/provider_packet_contract.py")
    suite_file = "properties.py" if suite_revision == "r1" else "properties_r2.py"
    suite = load_module("packet_properties", HERE / suite_file)
    started = time.perf_counter()
    result = suite.run_suite(subject, seed)
    result["elapsed_seconds"] = time.perf_counter() - started
    return result


def invoke(kind, directory, seed, suite_revision="r1"):
    started = time.perf_counter()
    try:
        result = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--worker", kind,
             "--subject-dir", str(directory), "--seed", str(seed), "--suite", suite_revision],
            check=False, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return {"harness_status": "TIMEOUT", "wall_seconds": time.perf_counter() - started}
    if result.returncode:
        return {"harness_status": "WORKER_ERROR", "exit_code": result.returncode,
                "diagnostic": result.stderr[-2000:]}
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"harness_status": "INVALID_WORKER_JSON"}
    if not isinstance(value, dict):
        return {"harness_status": "INVALID_WORKER_SHAPE"}
    if kind == "baseline" and (value.get("tests_run") != 11 or value.get("skipped") != 0):
        return {"harness_status": "INVALID_BASELINE_LEDGER", "tests_run": value.get("tests_run"),
                "skipped": value.get("skipped"), "worker_passed": value.get("passed")}
    value["harness_status"] = "EXECUTED"
    value["wall_seconds"] = time.perf_counter() - started
    return value


def summarize_properties(result):
    if result.get("harness_status") != "EXECUTED":
        return result
    cases = result.get("cases", [])
    if (not cases or len({c["id"] for c in cases}) != len(cases)
            or any(type(c.get("pass")) is not bool
                   or c.get("expected") not in ("ACCEPT", "DENY")
                   or c.get("observed") not in ("ACCEPT", "DENY", "ERROR")
                   or (c["pass"] and c["expected"] != c["observed"]) for c in cases)
            or type(result.get("invocation_count")) is not int
            or result["invocation_count"] < len(cases)):
        return {"harness_status": "INVALID_CASE_LEDGER"}
    failed = [c for c in cases if not c["pass"]]
    return {"harness_status": "EXECUTED", "cases_run": len(cases),
            "invocation_count": result["invocation_count"],
            "passed": not failed, "failure_count": len(failed),
            "false_accepts": sum(c["expected"] == "DENY" and c["observed"] == "ACCEPT" for c in cases),
            "false_rejects": sum(c["expected"] == "ACCEPT" and c["observed"] == "DENY" for c in cases),
            "unexpected_errors": sum(c["observed"] == "ERROR" for c in cases),
            "failed_examples": failed[:12],
            "observation_sha256": sha256(canonical(cases).encode()),
            "elapsed_seconds": result["elapsed_seconds"],
            "wall_seconds": result["wall_seconds"]}


def depth_observation(module):
    raw = b"[" * 1005 + b"0" + b"]" * 1005
    result = {"expected": "DENY", "input_bytes": len(raw), "input_sha256": sha256(raw)}
    try:
        module.parse(raw, trusted_source_sha="a" * 40)
        result.update({"observed": "ACCEPT", "contract_conforms": False})
    except module.Denied as exc:
        result.update({"observed": "DENY", "reason": str(exc), "contract_conforms": True})
    except BaseException as exc:
        result.update({"observed": "ERROR", "error_type": type(exc).__name__, "contract_conforms": False})
    return result


def execute(seed, suite_revision="r1", source_variant="original"):
    original = SOURCE.read_bytes()
    if sha256(original) != SOURCE_SHA256:
        raise ValueError("Pinned component drift: a new candidate requires a new declaration")
    if sha256(TESTS.read_bytes()) != TESTS_SHA256:
        raise ValueError("Pinned baseline suite drift")
    derivation = {"kind": source_variant, "base_sha256": SOURCE_SHA256}
    if source_variant == "json-depth-guard":
        old = "except (UnicodeDecodeError, json.JSONDecodeError) as exc:"
        new = "except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:"
        if original.decode().count(old) != 1:
            raise ValueError("Ambiguous candidate repair site")
        original = original.decode().replace(old, new, 1).encode()
        derivation.update({"old": old, "new": new})
    derivation["subject_sha256"] = sha256(original)
    reference_id = "original" if source_variant == "original" else "json_depth_guard_reference"
    definitions = json.loads((HERE / "mutants.json").read_text())
    mutations = definitions["mutations"]
    if len({item["id"] for item in mutations}) != len(mutations):
        raise ValueError("Duplicate mutation identities")
    rows = []
    with tempfile.TemporaryDirectory(prefix="packet-method-trial-") as temporary:
        parent = Path(temporary)
        variants = [{"id": reference_id, "kind": "reference", "content": original}]
        for item in mutations:
            source = original.decode()
            if source.count(item["old"]) != 1:
                raise ValueError("Nonunique mutation site: " + item["id"])
            changed = source.replace(item["old"], item["new"], 1)
            compile(changed, item["id"], "exec")
            variants.append({"id": item["id"], "kind": item["kind"], "content": changed.encode()})
        for variant in variants:
            directory = parent / variant["id"]
            (directory / "scripts").mkdir(parents=True)
            (directory / "tests").mkdir()
            (directory / "scripts/provider_packet_contract.py").write_bytes(variant["content"])
            shutil.copyfile(TESTS, directory / "tests/test_provider_packet_contract.py")
            baseline = invoke("baseline", directory, seed, suite_revision)
            properties = summarize_properties(invoke("properties", directory, seed, suite_revision))
            rows.append({"id": variant["id"], "kind": variant["kind"],
                         "subject_sha256": sha256(variant["content"]),
                         "baseline": baseline, "properties": properties})
        calibration = {}
        control_dir = parent / reference_id
        control_test = control_dir / "tests/test_provider_packet_contract.py"
        original_test_bytes = control_test.read_bytes()
        try:
            # Execute two defective test-suite controls through the same worker.
            import_prefix = original_test_bytes.decode().split("class PacketContractTests")[0]
            control_test.write_text(import_prefix)
            calibration["empty_suite"] = invoke("baseline", control_dir, seed)
            control_test.write_text(original_test_bytes.decode().replace(
                "class PacketContractTests", "@unittest.skip('calibration control')\nclass PacketContractTests", 1))
            calibration["skipped_suite"] = invoke("baseline", control_dir, seed)
        finally:
            control_test.write_bytes(original_test_bytes)
        calibration["inconsistent_property_ledger"] = summarize_properties({
            "harness_status": "EXECUTED", "invocation_count": 1,
            "cases": [{"id": "control", "expected": "DENY", "observed": "ACCEPT", "pass": True}]})
        calibration_pass = (calibration["empty_suite"]["harness_status"] == "INVALID_BASELINE_LEDGER"
                            and calibration["skipped_suite"]["harness_status"] == "INVALID_BASELINE_LEDGER"
                            and calibration["inconsistent_property_ledger"]["harness_status"] == "INVALID_CASE_LEDGER")
        reduction_module = load_module("packet_reduction", HERE / "reduction.py")
        original_module = load_module("packet_reduction_reference", parent / reference_id / "scripts/provider_packet_contract.py")
        mutant_module = load_module("packet_reduction_duplicate", parent / "duplicate_field_guard_removed/scripts/provider_packet_contract.py")
        reduction = reduction_module.run_reduction(original_module, mutant_module, seed)
        reduction_control = reduction_module.run_reduction(original_module, original_module, seed)
        calibration["unchanged_module_reduction"] = {key: reduction_control[key] for key in (
            "status", "reduction_status", "oracle_calls", "original_observation")}
        calibration_pass = calibration_pass and reduction_control["status"] == "ORIGINAL_NOT_REPRODUCED"
        base_module = load_module("packet_unmodified_base", SOURCE)
        depth_diagnostic = {"unmodified_base": depth_observation(base_module),
                            "trial_reference": depth_observation(original_module)}
    controls = [row for row in rows if row["kind"] != "fault"]
    controls_pass = all(row[arm].get("passed") is True for row in controls for arm in ("baseline", "properties"))
    controls_match = all(row["properties"].get("observation_sha256") == rows[0]["properties"].get("observation_sha256") for row in controls)
    harness_pass = all(row[arm].get("harness_status") == "EXECUTED" for row in rows for arm in ("baseline", "properties"))
    faults = [row for row in rows if row["kind"] == "fault"]
    base_detected = [row["id"] for row in faults if row["baseline"].get("passed") is False]
    prop_detected = [row["id"] for row in faults if row["properties"].get("passed") is False]
    reduction_pass = reduction.get("status") == "PASS"
    depth_pass = depth_diagnostic["trial_reference"]["contract_conforms"]
    all_pass = controls_pass and controls_match and harness_pass and reduction_pass and calibration_pass and depth_pass
    comparison_admissible = controls_pass and controls_match and harness_pass and calibration_pass and depth_pass
    try:
        checkout = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, check=True,
                                  capture_output=True, text=True).stdout.strip()
    except subprocess.CalledProcessError:
        checkout = None
    files = [SOURCE, TESTS, ROOT / ".github/workflows/packet-method-trials.yml"] + [
        HERE / name for name in ("README.md", "run.py", "properties.py", "reduction.py", "mutants.json")]
    if suite_revision == "r2":
        files.append(HERE / "properties_r2.py")
    return {"schema": "packet-method-trial/v2", "classification": "EXECUTED_PASSED" if all_pass else "EXECUTED_FAILED",
            "scope": "PUBLIC_SYNTHETIC_PACKET_CONTRACT_ONLY", "seed": seed,
            "property_suite_revision": suite_revision, "subject_derivation": derivation,
            "source_base_commit": definitions["source_commit"], "checkout_commit": checkout,
            "file_sha256": {str(p.relative_to(ROOT)): sha256(p.read_bytes()) for p in files},
            "environment": {"python": sys.version, "platform": platform.platform(),
                            "run_id": os.environ.get("GITHUB_RUN_ID"), "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
                            "runner_os": os.environ.get("RUNNER_OS"), "runner_arch": os.environ.get("RUNNER_ARCH"),
                            "image_os": os.environ.get("ImageOS"), "image_version": os.environ.get("ImageVersion")},
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "controls": {"reference_and_equivalent_pass": controls_pass, "equivalent_observations_match": controls_match,
                         "workers_executed": harness_pass, "reduction_pass": reduction_pass,
                         "measurement_negative_controls_rejected": calibration_pass,
                         "reference_depth_contract_pass": depth_pass},
            "summary": {"comparison_admissible": comparison_admissible, "unique_faults": len(faults),
                        "baseline_detected": base_detected if comparison_admissible else None,
                        "properties_detected": prop_detected if comparison_admissible else None,
                        "additional_detected": sorted(set(prop_detected) - set(base_detected)) if comparison_admissible else None,
                        "baseline_only_detected": sorted(set(base_detected) - set(prop_detected)) if comparison_admissible else None,
                        "survived_both": [row["id"] for row in faults if row["id"] not in set(base_detected + prop_detected)] if comparison_admissible else None},
            "variants": rows, "reduction": reduction, "measurement_calibration": calibration,
            "depth_diagnostic": depth_diagnostic,
            "limitations": ["One hand-selected fault population on one existing component; no general efficacy estimate.",
                            "Generated suite is additive and uses more cases; not an equal-budget method comparison.",
                            "Fault author saw existing tests; authors share model/source ancestry.",
                            "Seeds and runtime replays measure variation/repeatability, not independent defect samples.",
                            "No native provider operation or model inference was exercised."]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=101)
    parser.add_argument("--out", type=Path, default=Path(".method-trials/receipt.json"))
    parser.add_argument("--worker", choices=("baseline", "properties"))
    parser.add_argument("--subject-dir", type=Path)
    parser.add_argument("--suite", choices=("r1", "r2"), default="r1")
    parser.add_argument("--source-variant", choices=("original", "json-depth-guard"), default="original")
    args = parser.parse_args()
    if args.worker:
        print(canonical(worker(args.worker, args.subject_dir, args.seed, args.suite)))
        return 0
    receipt = execute(args.seed, args.suite, args.source_variant)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    print("METHOD_TRIAL_RECEIPT " + canonical(receipt))
    print("RECEIPT_SHA256 " + sha256(args.out.read_bytes()))
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as handle:
            handle.write("## Packet method trial\n\n" + receipt["classification"] + "\n\n")
            handle.write("| Seed | Baseline detected | Generated detected | Unique faults |\n|---|---|---|---|\n")
            base_score = len(receipt['summary']['baseline_detected']) if receipt['summary']['comparison_admissible'] else "inadmissible"
            property_score = len(receipt['summary']['properties_detected']) if receipt['summary']['comparison_admissible'] else "inadmissible"
            handle.write(f"| {args.seed} | {base_score} | {property_score} | {receipt['summary']['unique_faults']} |\n")
    return 0 if receipt["classification"] == "EXECUTED_PASSED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
