"""Dynamic DLE assignment -> fixed CPU profile -> native v2 receipt adversarial reps."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import gha_assignment_contract as contract
import gha_assignment_execute as execute
import gha_workload_request as profile
import foundry_directory_custody_profile as foundry_directory
import toolbelt_timeline_profile as toolbelt
import verify_gha_assignment_receipt as verifier

SOURCE = "a" * 40
RUN_ID = "38544093548"
TOOLBELT_TEST_EVIDENCE = b"synthetic Tool Belt receipt used only by the v2 binding test"
TOOLBELT_TEST_DIGEST = hashlib.sha256(TOOLBELT_TEST_EVIDENCE).hexdigest()
FOUNDRY_DIRECTORY_TEST_EVIDENCE = b"synthetic Foundry directory receipt used only by the v2 binding test"
FOUNDRY_DIRECTORY_TEST_DIGEST = hashlib.sha256(FOUNDRY_DIRECTORY_TEST_EVIDENCE).hexdigest()


def fresh(profile_id="cpu-x64-arithmetic-v1"):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    return {
        "schema": contract.SCHEMA,
        "assignment_id": "gha-cpu-integ-test-001",
        "nonce": "5" * 32,
        "profile_id": profile_id,
        "profile_sha256": profile.plan(contract.PROFILES[profile_id])["request_sha256"],
        "source_sha": SOURCE,
        "authority_sha256": "b" * 64,
        "issued_at": (now-timedelta(seconds=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": (now+timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "data_class": "public-synthetic",
        "max_attempts": 1,
        "max_cost_usd": 0,
    }


def built(profile_id="cpu-x64-arithmetic-v1"):
    envelope = fresh(profile_id)
    raw = json.dumps(envelope, sort_keys=True)
    plan = execute.plan(raw, SOURCE)
    machine = "aarch64" if profile_id == "cpu-arm64-contract-v1" else "x86_64"
    runner_arch = "X64" if machine == "x86_64" else "ARM64"
    if profile_id == "microsoft-devproxy-mock-v1":
        fixed_result = {
            "oracle_verified": True, "classification": "PASS",
            "mock_only": True, "provider_access_verified": False,
            "verdict_sha256": "c" * 64,
        }
    elif profile_id == "azurite-blob-transport-v1":
        fixed_result = {
            "oracle_verified": True, "classification": "PASS",
            "emulator_only": True, "provider_access_verified": False,
            "verdict_sha256": "d" * 64,
        }
    elif profile_id == "mail-openworker-scripted-v1":
        fixed_result = {
            "oracle_verified": True, "classification": "PASS",
            "source_commit": "ecb445490fc054d52b8ea610d97ba947f57033d2",
            "scripted_provider_only": True,
            "headless_engine_executed": True,
            "approval_denial_verified": True, "clean_restart_verified": True,
            "real_mail": False, "model_inference": False,
            "dependency_hash_locked": False, "atif_schema": "ATIF-v1.7",
            "run_count": 2, "denied_calls": 2, "package_count": 1,
            "dependency_sha256": "d" * 64, "venv_size_bytes": 1,
            "elapsed_seconds": 1.0, "verdict_sha256": "a" * 64,
        }
    elif profile_id == "mail-openworker-headless-v1":
        fixed_result = {
            "oracle_verified": True, "classification": "PASS",
            "upstream_commit": "ecb445490fc054d52b8ea610d97ba947f57033d2",
            "connector_blob_sha": "7be4e1f9e78e8fd9d1ef81b58bbc86a916c48e76",
            "headless_blob_sha": "3cadae25bd4a3c90d363ae296522058e578af917",
            "control_count": 12, "fake_readonly": True,
            "duplicate_attachments_visible": True,
            "no_smtp_attempts": True, "isolated_defaults": True,
            "same_name_second_unaddressable": True,
            "attachment_download_occurrence_complete": False,
            "real_mail": False, "model_inference": False,
            "headless_engine_run": False, "verdict_sha256": "e"*64,
        }
    elif profile_id == "mail-temporal-swipl-r2":
        fixed_result={
            "oracle_verified":True,"classification":"PASS",
            "native_engine_executed":True,
            "interpreter_version":"SWI-Prolog version 9.0.4",
            "source_sha256":"a"*64,
            "clean_replay_verified":True,"source_occurrences":8,
            "independent_test_cases":9,"contradiction_preserved":True,
            "derivation_quarantined":True,"cross_tenant_blocked":True,
            "model_inference":False,"native_pst_qualified":False,
            "verdict_sha256":"b"*64,
        }
    elif profile_id == "mail-temporal-postgres-r2":
        fixed_result={
            "oracle_verified":True,"classification":"PASS",
            "native_postgres_executed":True,"engine_version":"18.7",
            "image_digest":"e754b839f447639b7004895f4d8a4bfcb4e9dbe3a1bc035f27f646562a16fd61",
            "source_occurrences":6,"qualified_cases":8,
            "valid_knowledge_separate":True,"same_source_overlap_denied":True,
            "different_source_overlap_preserved":True,
            "immutable_source_denied":True,"restart_verified":True,
            "cross_tenant_blocked":True,"network_port_published":False,
            "model_inference":False,"native_pst_qualified":False,
            "fixture_sha256":"da98edee7df6154843599023423852976aec7399d710382aaedaac155dda984e",
            "verdict_sha256":"b"*64,
        }
    elif profile_id == "mail-xtdb-frozen-oracle-r3":
        fixed_result={
            "oracle_verified":True,"classification":"PASS",
            "native_xtdb_executed":True,
            "engine_digest":"aa7483e48674446a4892e0ea56a0953502fa5ccb9c4c803a9fb569ea5f0c28fe",
            "case_count":8,"source_occurrences":6,"claim_occurrences":6,
            "frozen_gold_parity":True,"restart_verified":True,
            "native_sql_join_verified":False,"adapter_source_join_verified":True,
            "cross_tenant_filtered":True,"source_upsert_risk":True,
            "native_system_time_parity":False,"native_source_immutability":False,
            "model_inference":False,"native_pst_qualified":False,
            "fixture_sha256":"a"*64,"verdict_sha256":"b"*64,
        }
    elif profile_id == "mail-temporal-xtdb-r2":
        fixed_result={
            "oracle_verified":True,"classification":"PASS",
            "xtdb_engine_executed":True,
            "image_digest":"aa7483e48674446a4892e0ea56a0953502fa5ccb9c4c803a9fb569ea5f0c28fe",
            "source_occurrences":3,"system_history_verified":True,
            "valid_time_verified":True,"restart_verified":True,
            "private_internal_network":True,
            "same_eight_case_oracle_qualified":False,
            "model_inference":False,"native_pst_qualified":False,
            "source_sha256":"a"*64,"verdict_sha256":"b"*64,
        }
    elif profile_id == "mail-evidence-go-v1":
        fixed_result = {
            "oracle_verified": True, "classification": "PASS",
            "typed_only": True, "model_inference": False, "question_count": 21,
            "source_occurrences": 8, "attachment_occurrences": 5,
            "false_merge_count": 0, "cross_tenant_leaks": 0,
            "restart_verified": True, "native_pst_qualified": False,
            "corpus_sha256": "f"*64, "verdict_sha256": "e"*64,
        }
    elif profile_id == "mail-ragmail-loss-v1":
        fixed_result = {
            "oracle_verified": True, "classification": "PASS",
            "upstream_commit": "afab46bfdd83d11af8bacee8231871ff1292fced",
            "source_blob_sha": "5a9ee91a0f1b7d04439ab8808bf7b1c88df868d6",
            "evidence_loss_confirmed": True,
            "dropped_messages": 2, "dropped_attachments": 1,
            "reader_qualified": False, "verdict_sha256": "c" * 64,
        }
    elif profile_id == "mail-openworker-policy-v1":
        fixed_result = {
            "oracle_verified": True, "classification": "PASS",
            "model_inference": False, "mail_credential_access": False,
            "source_blob_sha": "d621e606eea85be031c27237b0bc2ffcdfe590cb",
            "control_count": 8,
            "upstream_commit": "ecb445490fc054d52b8ea610d97ba947f57033d2",
            "verdict_sha256": "e" * 64,
        }
    elif profile_id == "mail-synthetic-baseline-v1":
        fixed_result = {
            "oracle_verified": True, "classification": "PASS",
            "retrieval_only": True, "model_inference": False,
            "query_count": 9, "fixture_sha256": "e" * 64,
        }
    elif profile_id == "cpu-x64-arithmetic-v1":
        fixed_result = profile._execute("arithmetic-oracle", 30)
    elif profile_id == profile.CEDAR_PROFILE:
        fixed_result = {
            "classification": "PASS", "oracle_verified": True, "fixture_retired": True,
            "fixture_sha256": "29a38df816a1ec53e1cb9bafe57cb254f03c7507979b5550fee00f8c09457d34",
            "node_version": "v22.23.5", "chrome_version": "Google Chrome 158.0.8127.88",
            "controls": 3, "trials": 10, "elapsed_ms": 15128,
        }
    elif profile_id == profile.STUDIO_PROFILE:
        # Synthetic v2 contract only. test_studio_replay exercises the real Node fixture.
        fixed_result = {
            "classification": "PASS", "oracle_verified": True,
            "source_sha256": "a619c1bd1110c7170982e5020d33b2709365a83569e772624996678fefdb21e1",
            "node_version": "v22.0.0", "exit_code": 0,
            "counts": {
                "mode": "reference simulation", "cells": 36, "indexWrong": 18,
                "idWrong": 0, "idStaleOverwrite": 18, "guardRejected": 27,
                "guardSafe": 9, "inputUnchanged": 36, "rowGuardApplied": 18,
                "rowGuardRejected": 18,
            },
        }
    elif profile_id == toolbelt.PROFILE:
        fixed_result = {
            "oracle_verified": True, "classification": "PASS", "fixture_retired": True,
            "harness_commit": toolbelt.HARNESS_COMMIT, "foundry_commit": toolbelt.FOUNDRY_COMMIT,
            "runtime_evidence_sha256": TOOLBELT_TEST_DIGEST,
        }
    elif profile_id == foundry_directory.PROFILE:
        fixed_result = {
            "oracle_verified": True, "classification": "PASS", "fixture_retired": True,
            "foundry_commit": foundry_directory.CANDIDATE, "predecessor_commit": foundry_directory.PREDECESSOR,
            "runtime_evidence_sha256": FOUNDRY_DIRECTORY_TEST_DIGEST,
        }
    else:
        fixed_result = {"oracle_verified": True, "classification": "PASS"}
    with patch.object(profile.platform, "system", return_value="Linux"), \
         patch.object(profile.platform, "machine", return_value=machine), \
         patch.object(profile, "_execute", return_value=fixed_result), \
         patch.dict(os.environ, {"RUNNER_ARCH": runner_arch,
                                "GITHUB_SHA": SOURCE, "GITHUB_RUN_ID": RUN_ID,
                                "GITHUB_RUN_ATTEMPT": "1"}):
        result = execute.run(raw, SOURCE, plan["assignment_sha256"])
    encoded = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    return raw, plan, result, encoded


def check(raw, receipt, runner, **kwargs):
    return verifier.evaluate(
        assignment_json=raw, receipt_bytes=receipt, trusted_source_sha=SOURCE,
        trusted_run_id=RUN_ID, trusted_runner=runner,
        trusted_receipt_sha256=hashlib.sha256(receipt).hexdigest(), **kwargs)


class AssignmentExecutionTests(unittest.TestCase):
    def test_typed_plan_cli_exports_only_the_admitted_profile_path(self):
        swi_profile = "mail-temporal-swipl-r2"
        cases = (
            (profile.CEDAR_PROFILE, profile.CEDAR_PATH, 0),
            (swi_profile, "requests/gha/mail-temporal-swipl-r2.json", 0),
            ("cpu-x64-arithmetic-v1", "requests/gha/cpu-x64-arithmetic-v1.json", 0),
            (swi_profile, None, 2),
        )
        for profile_id, request_path, expected_exit in cases:
            with self.subTest(profile_id=profile_id, expected_exit=expected_exit), \
                    tempfile.TemporaryDirectory() as td:
                envelope = fresh(profile_id)
                correlation_id = envelope["assignment_id"] if request_path else "wrong-id"
                output = Path(td) / "github-output"
                result = subprocess.run(
                    [sys.executable, str(ROOT / "scripts/gha_assignment_execute.py"),
                     "--action", "plan", "--assignment", json.dumps(envelope),
                     "--source-sha", SOURCE, "--correlation-id", correlation_id,
                     "--github-output", str(output)],
                    cwd=ROOT, capture_output=True, timeout=15, check=False,
                )
                self.assertEqual(result.returncode, expected_exit, result.stderr)
                if expected_exit:
                    self.assertFalse(output.exists())
                else:
                    fields = dict(line.split("=", 1) for line in output.read_text().splitlines())
                    self.assertEqual(fields.get("request_path"), request_path)

    def test_cedar_requires_first_typed_attempt(self):
        plan = profile.plan(profile.CEDAR_PATH)
        self.assertEqual((plan["runner"], plan["timeout_seconds"]), ("ubuntu-24.04", 300))
        with patch.object(profile, "_execute") as launch:
            with self.assertRaisesRegex(profile.Denied, "CEDAR_REQUIRES_TYPED_ASSIGNMENT"):
                profile.run(profile.CEDAR_PATH, profile.CEDAR_DIGEST)
            for attempt in ("", "2"):
                with patch.dict(os.environ, {"GITHUB_RUN_ATTEMPT": attempt}):
                    with self.assertRaisesRegex(profile.Denied, "CEDAR_FIRST_NATIVE_ATTEMPT_REQUIRED"):
                        profile.run(profile.CEDAR_PATH, profile.CEDAR_DIGEST, typed_assignment=True)
            launch.assert_not_called()
        result = subprocess.run(
            [sys.executable, "-IB", profile.__file__, "--action", "plan", "--request", profile.CEDAR_PATH],
            capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 2)

    def test_cedar_only_at_reviewed_path_and_digest(self):
        raw = (ROOT / profile.CEDAR_PATH).read_bytes()
        with tempfile.TemporaryDirectory() as td:
            requests = Path(td) / "requests" / "gha"
            requests.mkdir(parents=True)
            with patch.object(profile, "ROOT", Path(td)), patch.object(profile, "REQUEST_DIR", requests):
                for name, data in (("requests/gha/other.json", raw),
                                   (profile.CEDAR_PATH, raw.replace(b"300", b"240")),
                                   (profile.CEDAR_PATH, raw + b" ")):
                    (Path(td) / name).write_bytes(data)
                    with self.assertRaisesRegex(profile.Denied, "CEDAR_FIXED_PROFILE_REQUIRED"):
                        profile.plan(name)

    def test_native_two_shapes_have_independent_v2_oracle(self):
        # BrowserParity has a separate protected executor and paired-evidence oracle.
        for profile_id in contract.PROFILES.keys() - {execute.BROWSER_PROFILE}:
            with self.subTest(profile=profile_id):
                raw, p, receipt, encoded = built(profile_id)
                self.assertEqual(receipt["schema"], execute.RECEIPT_V2)
                self.assertNotIn("nonce", receipt)
                self.assertEqual(receipt["assignment_id"], "gha-cpu-integ-test-001")
                if profile_id == toolbelt.PROFILE:
                    with patch.object(toolbelt, "GOLD_EVIDENCE_SHA256", TOOLBELT_TEST_DIGEST):
                        v = check(raw, encoded, p["runner"], workload_evidence=TOOLBELT_TEST_EVIDENCE)
                elif profile_id == foundry_directory.PROFILE:
                    with patch.object(foundry_directory, "GOLD_EVIDENCE_SHA256", FOUNDRY_DIRECTORY_TEST_DIGEST):
                        v = check(raw, encoded, p["runner"], workload_evidence=FOUNDRY_DIRECTORY_TEST_EVIDENCE)
                else:
                    v = check(raw, encoded, p["runner"])
                self.assertEqual(v["classification"], "PASS")
                self.assertEqual(v["assignment_sha256"], p["assignment_sha256"])
                self.assertEqual(v["receipt_sha256"], hashlib.sha256(encoded).hexdigest())
                self.assertEqual(v["native_run_id"], RUN_ID)

    def test_browser_profile_stays_held_in_generic_executor(self):
        raw = json.dumps(fresh(execute.BROWSER_PROFILE), sort_keys=True)
        admitted = execute.plan(raw, SOURCE)
        self.assertEqual(admitted["profile_path"], "requests/gha/browserparity-chromium-fixture-v1.json")
        self.assertEqual(admitted["runner"], "ubuntu-24.04")
        self.assertEqual(admitted["timeout_seconds"], 240)
        with patch.object(profile.platform, "system", return_value="Linux"), \
             patch.object(profile.platform, "machine", return_value="x86_64"), \
             patch.dict(os.environ, {"RUNNER_ARCH": "X64", "GITHUB_SHA": SOURCE,
                                     "GITHUB_RUN_ID": RUN_ID, "GITHUB_RUN_ATTEMPT": "1"}), \
             patch.object(profile, "_execute") as cpu, \
             patch.object(execute, "browser_capture_candidate") as browser:
            with self.assertRaisesRegex(contract.Denied, "^BROWSER_DEPENDENCY_CUSTODY_NOT_QUALIFIED$"):
                execute.run(raw, SOURCE, admitted["assignment_sha256"])
        cpu.assert_not_called()
        browser.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "requires Linux pipe capacity controls")
    def test_browser_lifecycle_pressure_does_not_block_preflight(self):
        import fcntl

        program = (
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import lifecycle_events as events\n"
            "@events.operation('execution', 'verify_preimport_source', component='browserparity-host')\n"
            "def work():\n"
            "    return 'work entered'\n"
            "print('ready', flush=True)\n"
            "print(work(), flush=True)\n"
        )
        read_fd, write_fd = os.pipe()
        try:
            capacity = fcntl.fcntl(write_fd, fcntl.F_GETPIPE_SZ)
            os.set_blocking(write_fd, False)
            self.assertEqual(os.write(write_fd, b"x" * capacity), capacity)
            os.set_blocking(write_fd, True)
            try:
                result = subprocess.run(
                    [sys.executable, "-I", "-S", "-B", "-c", program, str(ROOT / "scripts")],
                    env={"PATH": "/usr/bin:/bin", "AD_LIFECYCLE_LEVEL": "debug",
                         "AD_HEARTBEAT_INTERVAL_SECONDS": "0"},
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=write_fd,
                    timeout=5, check=False,
                )
            except subprocess.TimeoutExpired as exc:
                self.fail(f"Browser preflight or exit blocked on full stderr ({exc.stdout!r})")
            self.assertEqual((result.returncode, result.stdout), (0, b"ready\nwork entered\n"))
        finally:
            os.close(write_fd)
            os.close(read_fd)

    def test_digest_drift_rejected_before_cpu_execution(self):
        raw, p, receipt, encoded = built()
        with patch.object(profile, "run", side_effect=AssertionError("must not execute")):
            with self.assertRaisesRegex(contract.Denied, "ASSIGNMENT_DIGEST_DRIFT"):
                execute.run(raw, SOURCE, "f"*64)
            with self.assertRaisesRegex(contract.Denied, "SOURCE_DRIFT"):
                execute.run(raw, "c"*40, p["assignment_sha256"])

    def test_native_oracle_rejects_metadata_and_receipt_forgery(self):
        raw, p, receipt, encoded = built()
        for changes in (
            {"assignment_id": "different-id"},
            {"nonce_sha256": "f"*64},
            {"authority_sha256": "f"*64},
            {"assignment_sha256": "f"*64},
            {"run_attempt": "2"},
            {"source_sha": "c"*40},
            {"observed_architecture": "aarch64"},
            {"qualified": False},
            {"result": dict(receipt["result"], task_count=257)},
            {"unexpected_command": "echo secret"},
        ):
            with self.subTest(changes=changes):
                modified = dict(receipt, **changes)
                corrupted = json.dumps(modified).encode()
                with self.assertRaises((contract.Denied, verifier.base.VerdictError)):
                    check(raw, corrupted, p["runner"])
        with self.assertRaisesRegex(verifier.base.VerdictError, "NATIVE_RUNNER_LABEL_MISMATCH"):
            check(raw, encoded, "ubuntu-24.04-arm")
        with self.assertRaisesRegex(verifier.base.VerdictError, "RECEIPT_ARTIFACT_HASH_MISMATCH"):
            verifier.evaluate(
                assignment_json=raw, receipt_bytes=encoded + b" ",
                trusted_source_sha=SOURCE, trusted_run_id=RUN_ID,
                trusted_runner=p["runner"],
                trusted_receipt_sha256=hashlib.sha256(encoded).hexdigest())


    def test_assignment_window_includes_issue_and_excludes_expiry(self):
        doc = fresh()
        raw = json.dumps(doc)
        start = contract._timestamp(doc["issued_at"])
        end = contract._timestamp(doc["expires_at"])
        tick = timedelta(microseconds=1)
        for clock in (start - timedelta(seconds=30), start - tick, end, end + tick):
            with self.subTest(clock=clock), self.assertRaisesRegex(
                contract.Denied, "ASSIGNMENT_EXPIRED_OR_FUTURE"
            ):
                contract.admit(raw, trusted_source_sha=SOURCE, now=clock)
        for clock in (start, end - tick):
            with self.subTest(clock=clock):
                plan = contract.admit(raw, trusted_source_sha=SOURCE, now=clock)
                self.assertEqual(plan["assignment_id"], doc["assignment_id"])

    def test_execution_rechecks_window_before_work_even_after_valid_plan(self):
        doc = fresh()
        raw = json.dumps(doc)
        start = contract._timestamp(doc["issued_at"])
        end = contract._timestamp(doc["expires_at"])
        with patch.object(contract, "datetime", wraps=datetime) as clock, \
                patch.object(profile, "run") as workload:
            clock.now.return_value = start
            digest = execute.plan(raw, SOURCE)["assignment_sha256"]
            for instant in (start - timedelta(seconds=1), end):
                clock.now.return_value = instant
                with self.subTest(instant=instant), self.assertRaisesRegex(
                    contract.Denied, "ASSIGNMENT_EXPIRED_OR_FUTURE"
                ):
                    execute.run(raw, SOURCE, digest)
            workload.assert_not_called()

    def test_historical_oracle_remains_replayable_after_assignment_expiry(self):
        raw, p, receipt, encoded = built()
        recorded = json.loads(raw)
        trusted_created = recorded["issued_at"]
        expired_clock = datetime.strptime(
            recorded["expires_at"], "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=timezone.utc) + timedelta(days=7)
        with self.assertRaisesRegex(contract.Denied, "ASSIGNMENT_EXPIRED_OR_FUTURE"):
            check(raw, encoded, p["runner"], now=expired_clock)
        verified = check(
            raw, encoded, p["runner"], trusted_native_created_at=trusted_created)
        self.assertEqual(verified["classification"], "PASS")
        self.assertEqual(verified["admission_time_basis"], "provider-native-run-created-at")
        self.assertEqual(verified["trusted_native_created_at"], trusted_created)

    def test_historical_run_cannot_precede_issue_or_follow_expiry(self):
        raw, p, receipt, encoded = built()
        recorded = json.loads(raw)
        start = datetime.strptime(
            recorded["issued_at"], "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=timezone.utc)
        for native_time in (
            (start - timedelta(minutes=3)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            (start - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            (start - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            recorded["expires_at"],
        ):
            with self.subTest(native_time=native_time), self.assertRaisesRegex(
                contract.Denied, "ASSIGNMENT_EXPIRED_OR_FUTURE"
            ):
                check(raw, encoded, p["runner"],
                      trusted_native_created_at=native_time)

    def test_malformed_or_conflicting_native_time_fails_closed(self):
        raw, p, receipt, encoded = built()
        for value in ("yesterday", "2026-10-14T16:00:00+00:00", "2026-13-14T16:00:00Z"):
            with self.subTest(value=value), self.assertRaisesRegex(
                verifier.base.VerdictError, "NATIVE_CREATED_AT_INVALID"
            ):
                check(raw, encoded, p["runner"], trusted_native_created_at=value)
        with self.assertRaisesRegex(
            verifier.base.VerdictError, "AMBIGUOUS_TRUSTED_TIME"
        ):
            check(raw, encoded, p["runner"], now=datetime.now(timezone.utc),
                  trusted_native_created_at=json.loads(raw)["issued_at"])

    def test_legacy_v1_stays_valid(self):
        self.assertEqual(profile.plan("requests/gha/cpu-x64-arithmetic-v1.json")["runner"], "ubuntu-24.04")
        self.assertEqual(profile.plan("requests/gha/cpu-arm64-contract-v1.json")["runner"], "ubuntu-24.04-arm")

    def test_denied_extra_cmd_never_reaches_profile(self):
        doc = fresh()
        doc["command"] = "curl example.com"
        with patch.object(profile, "run", side_effect=AssertionError("must not execute")):
            with self.assertRaisesRegex(contract.Denied, "ASSIGNMENT_FIELDS_DENIED"):
                execute.run(json.dumps(doc), SOURCE, "f"*64)


if __name__ == "__main__":
    unittest.main()
