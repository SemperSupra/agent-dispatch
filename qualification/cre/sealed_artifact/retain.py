#!/usr/bin/env python3
"""Retain bounded evidence for the fixed public sealed-recovery fixture only."""
import collections
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

DIGEST = "508e9fc3e55cc32815b98d76361c046fb87f5188b725fbad3ff6bd1009c45f0a"
NESTED = "169726e74583ce71a835877253fce3cc4ee03e851b2d861d0ca5ec46a11b833e"
SIZE = 18894
MAX_LOG = 1024 * 1024
MARKERS = {
    "unsealed_file_refused PASS", "wrong_digest_refused PASS",
    "independent_descriptor_pin PASS", "write_denied PASS",
    "shrink_denied PASS", "grow_denied PASS", "shared_write_map_denied PASS",
    "private_cow_original_preserved PASS", "after_witness_pin PASS",
    "after_consumer_pin PASS", "original_archive_preserved PASS",
    "owned_handle_closed PASS", "altered_archive_refused_before_import",
}
CASES = [
    {"case": "consumer_positive", "exit": 0, "output": "01ffff0f", "checks": 9},
    {"case": "consumer_malformed", "exit": 42, "output": "ffffffff", "checks": 9},
    {"case": "consumer_second", "exit": 0, "output": "000000ab", "checks": 9},
]
SOURCES = [
    ".github/workflows/cre-sealed-artifact.yml",
    "qualification/cre/sealed_artifact/main.go",
    "qualification/cre/sealed_artifact/witness.py",
    "qualification/cre/sealed_artifact/go.mod",
    "qualification/cre/sealed_artifact/retain.py",
    "qualification/cre/primitive_smoke/sealed/sealed.go",
    "qualification/cre/primitive_smoke/sealed/sealed_linux_amd64.go",
    "qualification/cre/r7_consumer/replay.py",
    "qualification/cre/protected_recovery/produce.py",
    "qualification/cre/protected_recovery/verify.py",
]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def validate(lines, mode):
    require(mode in ("custody", "runtime"), "mode")
    counts = collections.Counter(lines)
    require(all(counts[m] == 1 for m in MARKERS), "missing or repeated control marker")
    records = []
    for line in lines:
        if line.startswith("{"):
            record = json.loads(line)
            require(isinstance(record, dict), "non-object record")
            records.append(record)

    def one(key):
        matches = [r for r in records if key in r]
        require(len(matches) == 1, "missing or repeated " + key)
        return matches[0]

    parent = one("seal_observation")
    witness = one("effective_seals")
    historical = one("verifier")
    replay = one("historical_receipt_verified")
    seals = parent["seal_observation"]
    require(parent["mode"] == mode and parent["outcome"] == "PASS", "parent verdict")
    require(type(seals["seals"]) is int and seals["seals"] & 15 == 15
            and seals["bytes"] == SIZE and seals["sha256"] == DIGEST, "parent pin")
    require(witness["outcome"] == "PASS" and witness["effective_seals"] == seals["seals"]
            and witness["bytes"] == SIZE and witness["sha256"] == DIGEST, "witness pin")
    require(historical["verifier"] == "independent-fixed-byte-oracle"
            and historical["outcome"] == "PASS" and historical["checks"] == 27
            and historical["archive_sha256"] == NESTED, "historical checks")
    require(replay["mode"] == mode and replay["artifact"] == 15365399429
            and replay["archive_sha256"] == DIGEST
            and replay["historical_receipt_verified"] is True
            and replay["tampered_archive_refused"] is True, "replay identity")
    if mode == "runtime":
        require(replay["fresh_runtime"] is True and replay["owned_inventory_empty"] is True
                and replay["cases"] == CASES, "fresh runtime cases or retirement")
    else:
        require(replay["fresh_runtime"] is False
                and "cases" not in replay and "owned_inventory_empty" not in replay,
                "custody promoted to runtime")
    return {
        "observed_controls": sorted(MARKERS),
        "parent_seal_observation": seals,
        "independent_witness": {"bytes": witness["bytes"], "sha256": witness["sha256"],
                                "effective_seals": witness["effective_seals"]},
        "historical_verifier_checks": historical["checks"],
        "fresh_runtime": replay["fresh_runtime"],
        "fresh_runtime_cases": replay.get("cases", []),
        "owned_inventory_empty": replay.get("owned_inventory_empty"),
    }


def self_test():
    for mode in ("custody", "runtime"):
        parent = {"mode": mode, "outcome": "PASS",
                  "seal_observation": {"bytes": SIZE, "sha256": DIGEST, "seals": 15}}
        witness = {"outcome": "PASS", "bytes": SIZE, "sha256": DIGEST, "effective_seals": 15}
        history = {"verifier": "independent-fixed-byte-oracle", "outcome": "PASS",
                   "checks": 27, "archive_sha256": NESTED}
        replay = {"mode": mode, "artifact": 15365399429, "archive_sha256": DIGEST,
                  "historical_receipt_verified": True, "tampered_archive_refused": True,
                  "fresh_runtime": mode == "runtime"}
        if mode == "runtime":
            replay.update(cases=CASES, owned_inventory_empty=True)
        markers = sorted(MARKERS)
        records = [parent, witness, history, replay]
        def lines(items):
            return markers + [json.dumps(item) for item in items]
        good = lines(records)
        require(validate(good, mode)["fresh_runtime"] == (mode == "runtime"), "positive")
        bad = [good[1:], good + [markers[0]],
               lines([parent, parent, witness, history, replay]),
               lines([parent, dict(witness, sha256="wrong"), history, replay]),
               lines([parent, witness, dict(history, checks=26), replay]),
               lines([parent, witness, history, dict(replay, fresh_runtime=mode != "runtime")])]
        if mode == "runtime":
            bad += [lines([parent, witness, history, dict(replay, owned_inventory_empty=False)]),
                    lines([parent, witness, history, dict(replay, cases=CASES[:-1])])]
        for candidate in bad:
            try:
                validate(candidate, mode)
            except ValueError:
                continue
            raise RuntimeError("negative retention control accepted")
        print("retention " + mode + ": 1 positive and " + str(len(bad)) + " negative controls PASS")


def main():
    temp = Path(os.environ["RUNNER_TEMP"])
    out = temp / "cre-sealed-evidence"
    out.mkdir(exist_ok=True)
    mode = os.environ["MODE"]
    fetch = os.environ.get("FETCH_OUTCOME", "unknown")
    native = os.environ.get("NATIVE_OUTCOME", "unknown")
    receipt = {
        "schema": "cre.sealed-recovery-evidence/1",
        "scope": "fixed public archive descriptor and bounded recovery fixture only",
        "mode": mode, "run_id": os.environ.get("GITHUB_RUN_ID"),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "fetch_outcome": fetch, "native_outcome": native,
        "qualification_outcome": "UNKNOWN",
    }
    try:
        head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        require(head == os.environ.get("GITHUB_SHA"), "checkout identity")
        receipt["checkout_sha"] = head
        receipt["source_sha256"] = {
            path: hashlib.sha256(Path(path).read_bytes()).hexdigest() for path in SOURCES
        }
        log = temp / "cre-sealed-native.log"
        if log.is_file():
            require(log.stat().st_size <= MAX_LOG, "native log exceeds retention bound")
            raw = log.read_bytes()
            (out / "native.log").write_bytes(raw)
            receipt["native_log_sha256"] = hashlib.sha256(raw).hexdigest()
            receipt["native_log_bytes"] = len(raw)
            lines = raw.decode("utf-8", errors="strict").splitlines()
            receipt["seen_control_counts"] = {
                m: lines.count(m) for m in sorted(MARKERS)
            }
        else:
            lines = []
        if native == "success":
            require(fetch == "success", "native without successful acquisition")
            receipt["observed"] = validate(lines, mode)
            receipt["qualification_outcome"] = "PASS"
        elif native == "failure":
            receipt["qualification_outcome"] = "FAIL"
        elif native == "skipped":
            receipt["qualification_outcome"] = "NOT_RUN"
    except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError) as exc:
        receipt["qualification_outcome"] = "FAIL" if native == "success" else "UNKNOWN"
        receipt["retention_error_type"] = type(exc).__name__
        # Do not publish arbitrary record values or exception text.
    finally:
        (out / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print("retained qualification outcome:", receipt["qualification_outcome"])
    return 0 if receipt["qualification_outcome"] == "PASS" else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    else:
        sys.exit(main())
