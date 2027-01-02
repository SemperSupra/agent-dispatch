#!/usr/bin/env python3
"""Independently reduce an Agent Dispatch typed public CPU receipt.

Expects authoritative GitHub native run/source/runner metadata and an
artifact checksum *from outside the receipt*. The worker's self-reported
"qualified" boolean alone is never evidence of qualification. No API,
credentials, private data or scheduling; deterministic offline verification.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gha_workload_request as request
import toolbelt_timeline_profile as toolbelt
import foundry_directory_custody_profile as foundry_directory

SCHEMA = "gha-workload-verdict/v1"
HEX40 = re.compile(r"^[0-9a-f]{40}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")
RUN_ID = re.compile(r"^[1-9][0-9]{0,19}$")
# SHA-256 of the fixed temporal_sqlite SOURCE_ROWS in the R2 fixture encoding.
POSTGRES_R2_FIXTURE_SHA256 = "da98edee7df6154843599023423852976aec7399d710382aaedaac155dda984e"
RECEIPT_FIELDS = {
    "schema", "assignment_id", "data_class", "observed_architecture",
    "qualified", "request_path", "request_sha256", "requested_runner",
    "result", "run_attempt", "run_id", "shape_verified", "source_sha",
    "workload",
}
RESULT_FIELDS = {
    request.CEDAR_PROFILE: {"classification", "oracle_verified", "fixture_retired",
                            "node_version", "chrome_version", "fixture_sha256",
                            "controls", "trials", "elapsed_ms"},
    request.STUDIO_PROFILE: {"classification", "oracle_verified", "source_sha256",
                             "node_version", "exit_code", "counts"},
    toolbelt.PROFILE: {
        "classification", "oracle_verified", "fixture_retired", "runtime_evidence_sha256",
        "harness_commit", "foundry_commit",
    },
    foundry_directory.PROFILE: {
        "classification", "oracle_verified", "fixture_retired", "runtime_evidence_sha256",
        "foundry_commit", "predecessor_commit",
    },
    "arithmetic-oracle": {
        "classification", "oracle_verified", "task_count", "fixture_sha256"},
    "sealed-contract-native": {"classification", "oracle_verified"},
    "microsoft-devproxy-mock": {"classification", "oracle_verified", "mock_only", "provider_access_verified", "verdict_sha256"},
    "azurite-blob-transport": {"classification", "oracle_verified", "emulator_only", "provider_access_verified", "verdict_sha256"},
    "mail-synthetic-baseline": {
        "classification", "oracle_verified", "retrieval_only",
        "model_inference", "query_count", "fixture_sha256"},
    "mail-openworker-policy": {
        "classification", "oracle_verified", "model_inference",
        "mail_credential_access", "source_blob_sha", "control_count",
        "upstream_commit", "verdict_sha256"},
    "mail-ragmail-loss-witness": {
        "classification", "oracle_verified", "upstream_commit", "source_blob_sha",
        "evidence_loss_confirmed", "dropped_messages", "dropped_attachments",
        "reader_qualified", "verdict_sha256"},
    "mail-temporal-swipl-r2": {
        "classification","oracle_verified","native_engine_executed",
        "interpreter_version","source_sha256","clean_replay_verified",
        "source_occurrences","independent_test_cases","contradiction_preserved",
        "derivation_quarantined","cross_tenant_blocked","model_inference",
        "native_pst_qualified","verdict_sha256"},
    "mail-temporal-postgres-r2": {
        "classification","oracle_verified","native_postgres_executed",
        "engine_version","image_digest","source_occurrences","qualified_cases",
        "valid_knowledge_separate","same_source_overlap_denied",
        "different_source_overlap_preserved","immutable_source_denied",
        "restart_verified","cross_tenant_blocked","network_port_published",
        "model_inference","native_pst_qualified","fixture_sha256","verdict_sha256"},
    "mail-xtdb-frozen-oracle-r3": {
        "classification","oracle_verified","native_xtdb_executed",
        "engine_digest","case_count","source_occurrences","claim_occurrences",
        "frozen_gold_parity","restart_verified","cross_tenant_filtered",
        "native_sql_join_verified","adapter_source_join_verified",
        "source_upsert_risk","native_system_time_parity",
        "native_source_immutability","model_inference","native_pst_qualified",
        "fixture_sha256","verdict_sha256"},
    "mail-temporal-xtdb-r2": {
        "classification","oracle_verified","xtdb_engine_executed",
        "image_digest","source_occurrences","system_history_verified",
        "valid_time_verified","restart_verified","private_internal_network",
        "same_eight_case_oracle_qualified","model_inference",
        "native_pst_qualified","source_sha256","verdict_sha256"},
    "mail-evidence-go-challenge": {
        "classification", "oracle_verified", "typed_only", "model_inference",
        "question_count", "source_occurrences", "attachment_occurrences",
        "false_merge_count", "cross_tenant_leaks", "restart_verified",
        "native_pst_qualified", "corpus_sha256", "verdict_sha256"},
    "mail-openworker-headless-mail": {
        "classification", "oracle_verified", "upstream_commit",
        "connector_blob_sha", "headless_blob_sha", "control_count",
        "fake_readonly", "duplicate_attachments_visible", "no_smtp_attempts",
        "isolated_defaults", "same_name_second_unaddressable",
        "attachment_download_occurrence_complete", "real_mail", "model_inference",
        "headless_engine_run", "verdict_sha256"},
    "mail-qwen-real-cpu": {
        "classification","oracle_verified","model_inference","automatic_promotion",
        "model_sha256","engine_commit","engine_asset_sha256","corpus_sha256",
        "model_calls","transport","rows","verdict_sha256"},
    "mail-openworker-scripted": {
        "classification", "oracle_verified", "source_commit",
        "scripted_provider_only", "headless_engine_executed",
        "approval_denial_verified", "clean_restart_verified", "real_mail",
        "model_inference", "dependency_hash_locked", "atif_schema",
        "run_count", "denied_calls", "package_count", "dependency_sha256",
        "venv_size_bytes", "elapsed_seconds", "verdict_sha256"},
}
MAX_RECEIPT = 8192
PROFILE_EVIDENCE = {toolbelt.PROFILE: toolbelt, foundry_directory.PROFILE: foundry_directory}


class VerdictError(ValueError):
    pass


def expected_public_review_brief() -> dict:
    """Fixed fictional answer/anchor oracle, separate from Go producer."""
    def row(id_, language, question, asof, status, value, citations=(), attachments=()):
        return {"id": id_, "language": language, "question": question,
                "as_of": asof, "status": status, "value": value,
                "citations": list(citations), "attachments": list(attachments)}

    def citation(id_, raw, quote):
        data, anchor = raw.encode("utf-8"), quote.encode("utf-8")
        start = data.index(anchor)
        return {"OccurrenceID": id_, "SourceSHA256": hashlib.sha256(data).hexdigest(),
                "Start": start, "End": start + len(anchor), "Quote": quote}

    def attachment(id_, payload):
        return {"SourceOccurrenceID": "a-1", "AttachmentID": id_,
                "Filename": "report.txt", "SHA256": hashlib.sha256(payload.encode()).hexdigest()}

    return {"schema": "public-mail-review-brief/v1", "scope": "FICTIONAL_TYPED_ONLY", "rows": [
        row("budget-before", "en", "Budget before revision?", "2026-05-02T23:59:59Z", "SUPPORTED", "120", [citation("a-1", "Subject: Fictional coast budget\nCoast budget: 120 units.\n", "Coast budget: 120 units.")]),
        row("budget-after", "en", "Budget after revision?", "2026-05-03T12:00:00Z", "SUPPORTED", "150", [citation("b-1", "Subject: Fictional coast budget revision\nCoast budget: 150 units.\n", "Coast budget: 150 units.")]),
        row("approval-de", "de", "Genehmigungsstatus am 3. Mai?", "2026-05-03T17:00:00Z", "SUPPORTED", "denied", [citation("a-3", "Betreff: Küstenfreigabe\nBudgetfreigabe abgelehnt.\n", "Budgetfreigabe abgelehnt.")]),
        row("approval-th", "th", "สถานะอนุมัติวันที่ 5 พฤษภาคม?", "2026-05-05T09:00:00Z", "SUPPORTED", "approved", [citation("a-4", "เรื่อง: อนุมัติชายฝั่ง\nอนุมัติแล้ว\n", "อนุมัติแล้ว")]),
        row("unknown", "en", "Approval before any approval evidence?", "2026-05-01T18:00:00Z", "ABSTAIN", ""),
        row("attachments", "en", "Distinct report.txt attachments in a-1?", "", "SUPPORTED", "2", (), [attachment("a-1/0", "fictional report first attachment"), attachment("a-1/1", "fictional report second attachment")]),
    ]}


def verify_public_review_brief(brief: object) -> None:
    # Canonical JSON comparison distinguishes booleans from integers.
    if json.dumps(brief, sort_keys=True, ensure_ascii=False) != json.dumps(expected_public_review_brief(), sort_keys=True, ensure_ascii=False):
        raise VerdictError("GO_REVIEW_BRIEF_MISMATCH")


def strict_json(raw: bytes):
    def no_duplicate(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise VerdictError("DUPLICATE_RECEIPT_KEY")
            result[key] = value
        return result
    try:
        return json.loads(raw, object_pairs_hook=no_duplicate)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise VerdictError("RECEIPT_JSON_INVALID") from exc


def read_workload_evidence(workload: str, receipt_path: Path) -> bytes | None:
    profile = PROFILE_EVIDENCE.get(workload)
    if profile is None:
        return None
    path = receipt_path.with_name(profile.EVIDENCE)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > profile.MAX_EVIDENCE_BYTES:
        raise VerdictError("TOOLBELT_RUNTIME_EVIDENCE_MISSING" if profile is toolbelt
                           else "FOUNDRY_DIRECTORY_RUNTIME_EVIDENCE_MISSING")
    return path.read_bytes()


def evaluate(
    *, manifest_path: str, receipt_bytes: bytes, trusted_source_sha: str,
    trusted_run_id: str, trusted_runner: str, trusted_receipt_sha256: str,
    workload_evidence: bytes | None = None,
) -> dict:
    if len(receipt_bytes) < 50 or len(receipt_bytes) > MAX_RECEIPT:
        raise VerdictError("RECEIPT_SIZE_OUT_OF_BOUNDS")
    if not HEX64.fullmatch(trusted_receipt_sha256):
        raise VerdictError("TRUSTED_ARTIFACT_SHA_INVALID")
    if hashlib.sha256(receipt_bytes).hexdigest() != trusted_receipt_sha256:
        raise VerdictError("RECEIPT_ARTIFACT_HASH_MISMATCH")
    if not HEX40.fullmatch(trusted_source_sha) or not RUN_ID.fullmatch(trusted_run_id):
        raise VerdictError("NATIVE_RUN_IDENTITY_INVALID")
    doc = strict_json(receipt_bytes)
    if not isinstance(doc, dict) or set(doc) != RECEIPT_FIELDS:
        raise VerdictError("RECEIPT_SCHEMA_FIELDS_UNTRUSTED")
    if doc["schema"] != request.RECEIPT:
        raise VerdictError("RECEIPT_SCHEMA_MISMATCH")
    p = request.plan(manifest_path)
    must_match = {
        "request_path": manifest_path,
        "request_sha256": p["request_sha256"],
        "assignment_id": p["assignment_id"],
        "requested_runner": p["runner"],
        "workload": p["workload"],
        "data_class": "public-synthetic",
        "source_sha": trusted_source_sha,
        "run_id": trusted_run_id,
        "run_attempt": "1",
    }
    if not all(doc.get(k) == v for k, v in must_match.items()):
        raise VerdictError("RECEIPT_PROVENANCE_MISMATCH")
    if trusted_runner != p["runner"]:
        raise VerdictError("NATIVE_RUNNER_LABEL_MISMATCH")
    if (doc.get("observed_architecture") != p["expected_machine"]
            or doc["shape_verified"] is not True):
        raise VerdictError("NATIVE_SHAPE_NOT_VERIFIED")
    if doc["qualified"] is not True:
        raise VerdictError("WORKLOAD_NOT_QUALIFIED")
    result = doc["result"]
    allowed = RESULT_FIELDS[p["workload"]]
    # Historical v1 receipts retain their original scope; only receipts carrying
    # the independently checked extension attest the report.
    if p["workload"] == "mail-evidence-go-challenge" and isinstance(result, dict) and "review_brief" in result:
        allowed = allowed | {"review_brief"}
    if not isinstance(result, dict) or set(result) != allowed:
        raise VerdictError("WORKLOAD_RESULT_FIELDS_UNTRUSTED")
    if result["classification"] != "PASS" or result["oracle_verified"] is not True:
        raise VerdictError("WORKLOAD_ORACLE_NOT_VERIFIED")
    if p["workload"] == request.CEDAR_PROFILE:
        # Keep the fixture pin and expected controls independent of the worker.
        node = result["node_version"]
        chrome = result["chrome_version"]
        if (workload_evidence is not None or trusted_runner != "ubuntu-24.04"
                or result["fixture_sha256"] != "29a38df816a1ec53e1cb9bafe57cb254f03c7507979b5550fee00f8c09457d34"
                or result["fixture_retired"] is not True
                or type(result["controls"]) is not int or result["controls"] != 3
                or type(result["trials"]) is not int or result["trials"] != 10
                or type(result["elapsed_ms"]) is not int or not 0 <= result["elapsed_ms"] <= 300000
                or not isinstance(node, str) or not re.fullmatch(r"v[1-9][0-9]{1,2}[.][0-9]+[.][0-9]+", node)
                or int(node[1:].split(".", 1)[0]) < 22
                or not isinstance(chrome, str)
                or not re.fullmatch(r"Google Chrome [1-9][0-9]*[.][0-9]+[.][0-9]+[.][0-9]+", chrome)):
            raise VerdictError("CEDAR_ORACLE_MISMATCH")
    if p["workload"] == request.STUDIO_PROFILE:
        # 3 labels x 3 sizes x two binary factors. Every label/size has one
        # exact match, one benign reorder, and two conflicting rows.
        blocks = 3 * 3
        expected = {"mode": "reference simulation", "cells": blocks*4,
                    "indexWrong": blocks*2, "idWrong": 0, "idStaleOverwrite": blocks*2,
                    "guardRejected": blocks*3, "guardSafe": blocks, "inputUnchanged": blocks*4,
                    "rowGuardApplied": blocks*2, "rowGuardRejected": blocks*2}
        if (result["source_sha256"] != "a619c1bd1110c7170982e5020d33b2709365a83569e772624996678fefdb21e1"
                or type(result["exit_code"]) is not int or result["exit_code"] != 0
                or not isinstance(result["node_version"], str)
                or not re.fullmatch(r"v22[.][0-9]+[.][0-9]+", result["node_version"])
                or json.dumps(result["counts"], sort_keys=True) != json.dumps(expected, sort_keys=True)):
            raise VerdictError("STUDIO_ORACLE_MISMATCH")
    if p["workload"] == toolbelt.PROFILE:
        # #1544's independently retained 62-control receipt has no timestamps,
        # session IDs, secrets, or per-run nondeterministic fields.
        if (type(workload_evidence) is not bytes
                or not 1 <= len(workload_evidence) <= toolbelt.MAX_EVIDENCE_BYTES
                or hashlib.sha256(workload_evidence).hexdigest() != toolbelt.GOLD_EVIDENCE_SHA256
                or result["runtime_evidence_sha256"] != toolbelt.GOLD_EVIDENCE_SHA256
                or result["fixture_retired"] is not True
                or result["harness_commit"] != toolbelt.HARNESS_COMMIT
                or result["foundry_commit"] != toolbelt.FOUNDRY_COMMIT):
            raise VerdictError("TOOLBELT_INTEGRITY_OR_RETIREMENT_EVIDENCE_MISMATCH")
    if p["workload"] == foundry_directory.PROFILE:
        if (type(workload_evidence) is not bytes
                or not 1 <= len(workload_evidence) <= foundry_directory.MAX_EVIDENCE_BYTES
                or hashlib.sha256(workload_evidence).hexdigest() != foundry_directory.GOLD_EVIDENCE_SHA256
                or result["runtime_evidence_sha256"] != foundry_directory.GOLD_EVIDENCE_SHA256
                or result["fixture_retired"] is not True
                or result["foundry_commit"] != foundry_directory.CANDIDATE
                or result["predecessor_commit"] != foundry_directory.PREDECESSOR):
            raise VerdictError("FOUNDRY_DIRECTORY_INTEGRITY_OR_RETIREMENT_EVIDENCE_MISMATCH")
    if p["workload"] == "microsoft-devproxy-mock":
        if (result.get("mock_only") is not True or
                result.get("provider_access_verified") is not False or
                not isinstance(result.get("verdict_sha256"), str) or
                not HEX64.fullmatch(result["verdict_sha256"])):
            raise VerdictError("MOCK_RECEIPT_AUTHORITY_DENIED")
    if p["workload"] == "azurite-blob-transport":
        if (result.get("emulator_only") is not True or
                result.get("provider_access_verified") is not False or
                not isinstance(result.get("verdict_sha256"), str) or
                not HEX64.fullmatch(result["verdict_sha256"])):
            raise VerdictError("EMULATOR_RECEIPT_AUTHORITY_DENIED")
    if p["workload"] == "mail-qwen-real-cpu":
        from verify_mail_qwen_cases import grade
        try:
            if (type(result["verdict_sha256"]) is not str or
                    not HEX64.fullmatch(result["verdict_sha256"])):
                raise ValueError("MODEL_SOURCE_OUTPUT_HASH_INVALID")
            grade(result)
        except ValueError as exc:
            raise VerdictError(str(exc)) from exc
    if p["workload"] == "mail-openworker-scripted":
        if (result.get("source_commit") != "ecb445490fc054d52b8ea610d97ba947f57033d2" or
                result.get("scripted_provider_only") is not True or
                result.get("headless_engine_executed") is not True or
                result.get("approval_denial_verified") is not True or
                result.get("clean_restart_verified") is not True or
                result.get("real_mail") is not False or
                result.get("model_inference") is not False or
                result.get("dependency_hash_locked") is not False or
                result.get("atif_schema") != "ATIF-v1.7" or
                result.get("run_count") != 2 or
                type(result.get("denied_calls")) is not int or
                result["denied_calls"] < 2 or
                type(result.get("package_count")) is not int or
                result["package_count"] < 1 or
                type(result.get("venv_size_bytes")) is not int or
                result["venv_size_bytes"] < 1 or
                not isinstance(result.get("elapsed_seconds"), (float, int)) or
                not isinstance(result.get("dependency_sha256"), str) or
                not HEX64.fullmatch(result["dependency_sha256"]) or
                not isinstance(result.get("verdict_sha256"), str) or
                not HEX64.fullmatch(result["verdict_sha256"])):
            raise VerdictError("OPENWORKER_SCRIPTED_SCOPE_OR_PROVENANCE_INVALID")
    if p["workload"] == "mail-openworker-headless-mail":
        if (result.get("upstream_commit") != "ecb445490fc054d52b8ea610d97ba947f57033d2" or
                result.get("connector_blob_sha") != "7be4e1f9e78e8fd9d1ef81b58bbc86a916c48e76" or
                result.get("headless_blob_sha") != "3cadae25bd4a3c90d363ae296522058e578af917" or
                result.get("control_count") != 12 or
                result.get("fake_readonly") is not True or
                result.get("duplicate_attachments_visible") is not True or
                result.get("no_smtp_attempts") is not True or
                result.get("same_name_second_unaddressable") is not True or
                result.get("attachment_download_occurrence_complete") is not False or
                result.get("isolated_defaults") is not True or
                result.get("real_mail") is not False or
                result.get("model_inference") is not False or
                result.get("headless_engine_run") is not False or
                not isinstance(result.get("verdict_sha256"), str) or
                not HEX64.fullmatch(result["verdict_sha256"])):
            raise VerdictError("ORIGINAL_OPENWORKER_FAKE_MAIL_SCOPE_INVALID")
    if p["workload"] == "mail-temporal-swipl-r2":
        if (result.get("native_engine_executed") is not True or
                result.get("clean_replay_verified") is not True or
                result.get("contradiction_preserved") is not True or
                result.get("derivation_quarantined") is not True or
                result.get("cross_tenant_blocked") is not True or
                result.get("model_inference") is not False or
                result.get("native_pst_qualified") is not False or
                result.get("source_occurrences") != 8 or
                result.get("independent_test_cases") != 9 or
                not isinstance(result.get("interpreter_version"),str) or
                not result["interpreter_version"].startswith("SWI-Prolog version 9.") or
                not isinstance(result.get("source_sha256"),str) or
                not HEX64.fullmatch(result["source_sha256"]) or
                not isinstance(result.get("verdict_sha256"),str) or
                not HEX64.fullmatch(result["verdict_sha256"])):
            raise VerdictError("ORIGINAL_PROLOG_EVIDENCE_SCOPE_INVALID")
    if p["workload"] == "mail-temporal-postgres-r2":
        if (result.get("native_postgres_executed") is not True or
                not isinstance(result.get("engine_version"),str) or
                not result["engine_version"].startswith("18.7") or
                result.get("image_digest") !=
                    "e754b839f447639b7004895f4d8a4bfcb4e9dbe3a1bc035f27f646562a16fd61" or
                result.get("source_occurrences") != 6 or
                result.get("qualified_cases") != 8 or
                result.get("valid_knowledge_separate") is not True or
                result.get("same_source_overlap_denied") is not True or
                result.get("different_source_overlap_preserved") is not True or
                result.get("immutable_source_denied") is not True or
                result.get("restart_verified") is not True or
                result.get("cross_tenant_blocked") is not True or
                result.get("network_port_published") is not False or
                result.get("model_inference") is not False or
                result.get("native_pst_qualified") is not False or
                result.get("fixture_sha256") != POSTGRES_R2_FIXTURE_SHA256 or
                not isinstance(result.get("verdict_sha256"),str) or
                not HEX64.fullmatch(result["verdict_sha256"])):
            raise VerdictError("NATIVE_POSTGRES_TEMPORAL_SCOPE_INVALID")
    if p["workload"] == "mail-xtdb-frozen-oracle-r3":
        if (result.get("native_xtdb_executed") is not True or
                result.get("engine_digest") !=
                    "aa7483e48674446a4892e0ea56a0953502fa5ccb9c4c803a9fb569ea5f0c28fe" or
                result.get("case_count") != 8 or
                result.get("source_occurrences") != 6 or
                result.get("claim_occurrences") != 6 or
                result.get("frozen_gold_parity") is not True or
                result.get("native_sql_join_verified") is not False or
                result.get("adapter_source_join_verified") is not True or
                result.get("restart_verified") is not True or
                result.get("cross_tenant_filtered") is not True or
                result.get("source_upsert_risk") is not True or
                result.get("native_system_time_parity") is not False or
                result.get("native_source_immutability") is not False or
                result.get("model_inference") is not False or
                result.get("native_pst_qualified") is not False or
                not isinstance(result.get("fixture_sha256"),str) or
                not HEX64.fullmatch(result["fixture_sha256"]) or
                not isinstance(result.get("verdict_sha256"),str) or
                not HEX64.fullmatch(result["verdict_sha256"])):
            raise VerdictError("XTDB_FROZEN_TEMPORAL_GOLD_OR_SCOPE_INVALID")
    if p["workload"] == "mail-temporal-xtdb-r2":
        if (result.get("xtdb_engine_executed") is not True or
                result.get("image_digest")!=
                    "aa7483e48674446a4892e0ea56a0953502fa5ccb9c4c803a9fb569ea5f0c28fe" or
                result.get("source_occurrences")!=3 or
                result.get("system_history_verified") is not True or
                result.get("valid_time_verified") is not True or
                result.get("restart_verified") is not True or
                result.get("private_internal_network") is not True or
                result.get("same_eight_case_oracle_qualified") is not False or
                result.get("model_inference") is not False or
                result.get("native_pst_qualified") is not False or
                not isinstance(result.get("source_sha256"),str) or
                not HEX64.fullmatch(result["source_sha256"]) or
                not isinstance(result.get("verdict_sha256"),str) or
                not HEX64.fullmatch(result["verdict_sha256"])):
            raise VerdictError("ORIGINAL_XTDB_TEMPORAL_SCOPE_INVALID")
    if p["workload"] == "mail-evidence-go-challenge":
        if (result.get("typed_only") is not True or
                result.get("model_inference") is not False or
                result.get("question_count") != 21 or
                result.get("source_occurrences") != 8 or
                result.get("attachment_occurrences") != 5 or
                result.get("false_merge_count") != 0 or
                result.get("cross_tenant_leaks") != 0 or
                result.get("restart_verified") is not True or
                result.get("native_pst_qualified") is not False or
                not isinstance(result.get("corpus_sha256"), str) or
                not HEX64.fullmatch(result["corpus_sha256"]) or
                not isinstance(result.get("verdict_sha256"), str) or
                not HEX64.fullmatch(result["verdict_sha256"])):
            raise VerdictError("GO_EVIDENCE_SCOPE_OR_GOLD_MISMATCH")
        if "review_brief" in result:
            verify_public_review_brief(result["review_brief"])
    if p["workload"] == "mail-ragmail-loss-witness":
        if (result.get("evidence_loss_confirmed") is not True or
                result.get("reader_qualified") is not False or
                result.get("dropped_messages") != 2 or
                result.get("dropped_attachments") != 1 or
                result.get("upstream_commit") !=
                "afab46bfdd83d11af8bacee8231871ff1292fced" or
                result.get("source_blob_sha") !=
                "5a9ee91a0f1b7d04439ab8808bf7b1c88df868d6" or
                not isinstance(result.get("verdict_sha256"), str) or
                not HEX64.fullmatch(result["verdict_sha256"])):
            raise VerdictError("RAGMAIL_NEGATIVE_ORACLE_NOT_VERIFIED")
    if p["workload"] == "mail-openworker-policy":
        if (result.get("model_inference") is not False or
                result.get("mail_credential_access") is not False or
                result.get("upstream_commit") !=
                "ecb445490fc054d52b8ea610d97ba947f57033d2" or
                result.get("source_blob_sha") !=
                "d621e606eea85be031c27237b0bc2ffcdfe590cb" or
                result.get("control_count") != 8 or
                not isinstance(result.get("verdict_sha256"), str) or
                not HEX64.fullmatch(result["verdict_sha256"])):
            raise VerdictError("UPSTREAM_POLICY_SCOPE_MISMATCH")
    if p["workload"] == "mail-synthetic-baseline":
        if (result.get("retrieval_only") is not True or
                result.get("model_inference") is not False or
                result.get("query_count") != 9 or
                not isinstance(result.get("fixture_sha256"), str) or
                not HEX64.fullmatch(result["fixture_sha256"])):
            raise VerdictError("SYNTHETIC_MAIL_SCOPE_OR_RECEIPT_MISMATCH")
    if p["workload"] == "arithmetic-oracle":
        nums = [i**2 for i in range(256)]
        independent_digest = hashlib.sha256(
            json.dumps(nums, separators=(",", ":")).encode()).hexdigest()
        if result.get("task_count") != 256 or result.get("fixture_sha256") != independent_digest:
            raise VerdictError("ARITHMETIC_ORACLE_MISMATCH")
    return {
        "schema": SCHEMA,
        "assignment_id": p["assignment_id"],
        "native_run_id": trusted_run_id,
        "native_runner": trusted_runner,
        "source_sha": trusted_source_sha,
        "request_sha256": p["request_sha256"],
        "receipt_sha256": trusted_receipt_sha256,
        "classification": "PASS",
        "meaning": "provider-linked public CPU workcell and fixed workload receipt validated",
        "limitation": "does not attest Sidecar admission, autonomous workflow dispatch, or private workloads",
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--request", required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--runner", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    try:
        data = args.receipt.read_bytes()
        evidence = read_workload_evidence(request.plan(args.request)["workload"], args.receipt)
        result = evaluate(
            manifest_path=args.request,
            receipt_bytes=data,
            trusted_source_sha=args.source_sha,
            trusted_run_id=args.run_id,
            trusted_runner=args.runner,
            trusted_receipt_sha256=args.sha256,
            workload_evidence=evidence,
        )
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
        if request.plan(args.request)["workload"] == "mail-qwen-real-cpu":
            from verify_mail_qwen_cases import grade
            scores=grade(strict_json(data)["result"])
            print("GHA_MAIL_MODEL_SCORES="+json.dumps(scores,sort_keys=True,separators=(",",":")))
        print("GHA_RECEIPT_INDEPENDENT_VERDICT=PASS")
        return 0
    except (VerdictError, request.Denied, OSError) as exc:
        # Only internal uppercase error codes, never raw private provider data.
        reason = str(exc) if isinstance(exc, VerdictError) else "UNTRUSTED_EVIDENCE"
        print("GHA_RECEIPT_INDEPENDENT_VERDICT=FAIL_" + reason, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
