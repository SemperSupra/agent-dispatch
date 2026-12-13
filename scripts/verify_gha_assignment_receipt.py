#!/usr/bin/env python3
"""Independent native GHA source/runner/artifact/oracle check for v2 DLE receipts.

Native run/source/runner/receipt hash must be supplied by the observer, not
copied from the worker. DLE authority and duplicate-dispatch checks remain
separately mandatory for reconciliation; a green workflow is not authorization.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

import gha_assignment_contract as assignment
import gha_assignment_execute as executor
import gha_workload_request as profile
import verify_gha_typed_receipt as base

ADDITIONAL = {
    "assignment_sha256", "authority_sha256", "profile_id",
    "nonce_sha256", "expires_at",
}
FIELDS = base.RECEIPT_FIELDS | ADDITIONAL


def evaluate(*, assignment_json: str, receipt_bytes: bytes,
             trusted_source_sha: str, trusted_run_id: str,
             trusted_runner: str, trusted_receipt_sha256: str,
             now: datetime | None = None,
             trusted_native_created_at: str | None = None,
             workload_evidence: bytes | None = None,
             trusted_run_attempt: str | None = None,
             browser_archive_bytes: bytes | None = None,
             trusted_browser_archive_sha256: str | None = None,
             trusted_browser_stream_sha256: str | None = None) -> dict:
    if not base.HEX64.fullmatch(trusted_receipt_sha256):
        raise base.VerdictError("TRUSTED_ARTIFACT_SHA_INVALID")
    if not (50 <= len(receipt_bytes) <= base.MAX_RECEIPT):
        raise base.VerdictError("RECEIPT_SIZE_OUT_OF_BOUNDS")
    if hashlib.sha256(receipt_bytes).hexdigest() != trusted_receipt_sha256:
        raise base.VerdictError("RECEIPT_ARTIFACT_HASH_MISMATCH")
    # Live runner verification uses the current clock. Durable independent
    # reconciliation may instead use the provider's *native* run creation
    # timestamp. Never derive this from a self-reported worker receipt.
    if trusted_native_created_at is not None:
        if now is not None:
            raise base.VerdictError("AMBIGUOUS_TRUSTED_TIME")
        try:
            witness = assignment._timestamp(trusted_native_created_at)
        except assignment.Denied as exc:
            raise base.VerdictError("NATIVE_CREATED_AT_INVALID") from exc
    else:
        witness = now
    p = assignment.admit(
        assignment_json, trusted_source_sha=trusted_source_sha, now=witness)
    doc = base.strict_json(receipt_bytes)
    if not isinstance(doc, dict) or set(doc) != FIELDS:
        raise base.VerdictError("V2_RECEIPT_FIELDS_DENIED")
    if doc["schema"] != executor.RECEIPT_V2:
        raise base.VerdictError("V2_RECEIPT_SCHEMA_DENIED")
    required = {
        "assignment_id": p["assignment_id"],
        "assignment_sha256": p["assignment_sha256"],
        "authority_sha256": p["authority_sha256"],
        "profile_id": p["profile_id"],
        "nonce_sha256": hashlib.sha256(p["nonce"].encode("ascii")).hexdigest(),
        "expires_at": p["expires_at"],
    }
    if any(doc.get(key) != value for key, value in required.items()):
        raise base.VerdictError("DLE_ASSIGNMENT_PROVENANCE_MISMATCH")
    fixed = profile.plan(p["profile_path"])
    older = {key: doc[key] for key in base.RECEIPT_FIELDS}
    older["schema"] = profile.RECEIPT
    older["assignment_id"] = fixed["assignment_id"]
    # Reuse the existing independent workload oracle on the exact reviewed
    # profile, while verifying the true outer artifact hash above.
    inner = (json.dumps(older, sort_keys=True, indent=2) + "\n").encode("utf-8")
    evidence = (trusted_run_attempt, browser_archive_bytes,
                trusted_browser_archive_sha256, trusted_browser_stream_sha256)
    browser_fields = {}
    if p["profile_id"] == "browserparity-chromium-fixture-v1":
        import verify_browserparity_archive as archive
        if workload_evidence is not None:
            raise base.VerdictError("UNEXPECTED_WORKLOAD_EVIDENCE")
        if (trusted_native_created_at is None or trusted_run_attempt != "1" or
                any(v is None for v in evidence)):
            raise base.VerdictError("BROWSER_EXTERNAL_EVIDENCE_REQUIRED")
        if (not base.HEX40.fullmatch(trusted_source_sha) or
                not base.RUN_ID.fullmatch(trusted_run_id) or
                not base.HEX64.fullmatch(p["assignment_sha256"])):
            raise base.VerdictError("NATIVE_RUN_IDENTITY_INVALID")
        # Mirror v1's common provenance gate; the browser is deliberately not
        # added to the v1 oracle allowlist. Only v2 may consume this evidence.
        expected = {
            "request_path": p["profile_path"],
            "request_sha256": p["profile_sha256"],
            "requested_runner": fixed["runner"],
            "workload": "browserparity-chromium-fixture",
            "data_class": "public-synthetic",
            "source_sha": trusted_source_sha,
            "run_id": trusted_run_id,
            "run_attempt": "1",
            "observed_architecture": fixed["expected_machine"],
        }
        if (fixed["workload"] != expected["workload"] or
                fixed["request_sha256"] != p["profile_sha256"] or
                trusted_runner != fixed["runner"] or
                any(doc.get(k) != v for k, v in expected.items()) or
                doc["shape_verified"] is not True or doc["qualified"] is not True):
            raise base.VerdictError("BROWSER_NATIVE_PROVENANCE_MISMATCH")
        scope = hashlib.sha256("\0".join(("browserparity-run-scope/v1",
            trusted_source_sha, p["assignment_sha256"], trusted_run_id,
            trusted_run_attempt)).encode("ascii")).hexdigest()[:32]
        try:
            observed = archive.evaluate(browser_archive_bytes,
                trusted_archive_sha256=trusted_browser_archive_sha256,
                trusted_stream_sha256=trusted_browser_stream_sha256,
                trusted_run_scope=scope)
        except archive.stream.Denied as exc:
            raise base.VerdictError("BROWSER_RETAINED_EVIDENCE_DENIED") from exc
        if (observed["classification"] != "PASS" or
                json.dumps(doc["result"], sort_keys=True) !=
                json.dumps(observed["stream_verdict"], sort_keys=True)):
            raise base.VerdictError("BROWSER_RECEIPT_ORACLE_MISMATCH")
        existing = observed["stream_verdict"]
        browser_fields = {"browser_archive_sha256": observed["archive_sha256"],
                          "browser_stream_sha256": existing["stream_sha256"],
                          "browser_run_scope": scope}
    else:
        if any(v is not None for v in evidence):
            raise base.VerdictError("UNEXPECTED_BROWSER_EVIDENCE")
        existing = base.evaluate(
            manifest_path=p["profile_path"], receipt_bytes=inner,
            trusted_source_sha=trusted_source_sha, trusted_run_id=trusted_run_id,
            trusted_runner=trusted_runner,
            trusted_receipt_sha256=hashlib.sha256(inner).hexdigest(),
            workload_evidence=workload_evidence)
    return {
        "schema": "gha-dle-native-verdict/v1",
        "classification": "PASS",
        "assignment_id": p["assignment_id"],
        "assignment_sha256": p["assignment_sha256"],
        "authority_sha256": p["authority_sha256"],
        "profile_id": p["profile_id"],
        "profile_sha256": p["profile_sha256"],
        "native_run_id": trusted_run_id,
        "admission_time_basis": (
            "provider-native-run-created-at"
            if trusted_native_created_at is not None else "live-verification-clock"
        ),
        "trusted_native_created_at": trusted_native_created_at,
        "native_runner": trusted_runner,
        "source_sha": trusted_source_sha,
        "receipt_sha256": trusted_receipt_sha256,
        "oracle_classification": existing["classification"],
        **browser_fields,
        "limitation": "Does not independently prove Sidecar caller admission or no-duplicate native dispatch; reconcile from DLE and GitHub API.",
    }


def _bounded_read(path: Path, limit: int) -> bytes:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise base.VerdictError("UNSAFE_OR_OVERSIZED_EVIDENCE_FILE")
    with path.open("rb") as fh:
        raw = fh.read(limit + 1)
    if not 0 < len(raw) <= limit:
        raise base.VerdictError("EVIDENCE_FILE_SIZE_INVALID")
    return raw


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--assignment-json", required=True)
    ap.add_argument("--receipt", type=Path, required=True)
    ap.add_argument("--source-sha", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--runner", required=True)
    ap.add_argument("--sha256", required=True)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--native-created-at",
                    help="UTC timestamp from independently authenticated GitHub Actions run metadata, not a worker field")
    ap.add_argument("--native-run-attempt", help="Attempt from independently authenticated native run metadata")
    ap.add_argument("--browser-archive", type=Path, help="Retained evidence archive from independent custody")
    ap.add_argument("--browser-archive-sha256", help="Archive digest from independent custody")
    ap.add_argument("--browser-stream-sha256", help="Stream digest from independent custody")
    args = ap.parse_args()
    try:
        profiles = [
            workload for workload, profile in base.PROFILE_EVIDENCE.items()
            if args.receipt.with_name(profile.EVIDENCE).exists()
            or args.receipt.with_name(profile.EVIDENCE).is_symlink()
        ]
        if len(profiles) > 1:
            raise base.VerdictError("AMBIGUOUS_WORKLOAD_EVIDENCE")
        evidence = base.read_workload_evidence(profiles[0], args.receipt) if profiles else None
        kwargs = {}
        browser = (args.native_run_attempt, args.browser_archive,
                   args.browser_archive_sha256, args.browser_stream_sha256)
        if any(v is not None for v in browser):
            if (any(v is None for v in browser) or args.native_run_attempt != "1" or
                    args.native_created_at is None or
                    not base.HEX64.fullmatch(args.browser_archive_sha256) or
                    not base.HEX64.fullmatch(args.browser_stream_sha256)):
                raise base.VerdictError("BROWSER_EXTERNAL_EVIDENCE_REQUIRED")
            import verify_browserparity_archive as archive
            kwargs = dict(trusted_run_attempt=args.native_run_attempt,
                          browser_archive_bytes=_bounded_read(args.browser_archive, archive.MAX_ARCHIVE),
                          trusted_browser_archive_sha256=args.browser_archive_sha256,
                          trusted_browser_stream_sha256=args.browser_stream_sha256)
        result = evaluate(
            assignment_json=args.assignment_json, receipt_bytes=_bounded_read(args.receipt, base.MAX_RECEIPT),
            trusted_source_sha=args.source_sha, trusted_run_id=args.run_id,
            trusted_runner=args.runner, trusted_receipt_sha256=args.sha256,
            trusted_native_created_at=args.native_created_at,
            workload_evidence=evidence, **kwargs)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print("GHA_DLE_INDEPENDENT_VERDICT=PASS")
        return 0
    except (base.VerdictError, assignment.Denied, profile.Denied, OSError):
        print("GHA_DLE_INDEPENDENT_VERDICT=FAIL", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
