#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any

from truenas_session_manifest import SessionError, manifest_digest, validate_manifest
from truenas_operation_events import EventStream, EventPolicy, Correlation
from truenas_session_state import (
    CAPSULE_VERDICTS,
    CapsuleOutcome,
    decide_after_capsule,
    finalize_session,
)

RECEIPT_SCHEMA = "truenas-capsule-execution/v1"
SESSION_SCHEMA = "truenas-session-execution/v1"


def load_json(path: pathlib.Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SessionError(f"cannot read {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise SessionError(f"{path}: top-level value must be an object")
    return value


def provider_map(path: pathlib.Path) -> dict[str, dict[str, Any]]:
    doc = load_json(path)
    if doc.get("schema") != "truenas-capsule-providers/v1":
        raise SessionError("unsupported capsule provider registry schema")
    rows = doc.get("providers")
    if not isinstance(rows, list):
        raise SessionError("provider registry requires providers list")
    result: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            raise SessionError("provider registry contains invalid row")
        if row["id"] in result:
            raise SessionError(f"duplicate provider: {row['id']}")
        result[row["id"]] = row
    return result


def stable_topological_capsules(capsules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    remaining = list(capsules)
    emitted: list[dict[str, Any]] = []
    emitted_ids: set[str] = set()
    while remaining:
        found = None
        for index, capsule in enumerate(remaining):
            deps = set(capsule.get("dependencies") or [])
            if deps.issubset(emitted_ids):
                found = index
                break
        if found is None:
            raise SessionError("capsule dependency graph cannot be scheduled")
        capsule = remaining.pop(found)
        emitted.append(capsule)
        emitted_ids.add(capsule["id"])
    return emitted


def validate_capsule_receipt(
    receipt: dict[str, Any],
    capsule: dict[str, Any],
    provider: dict[str, Any],
    manifest_sha256: str,
) -> CapsuleOutcome:
    if receipt.get("schema") != RECEIPT_SCHEMA:
        raise SessionError(f"{capsule['id']}: unsupported capsule receipt schema")
    if receipt.get("capsule_id") != capsule["id"]:
        raise SessionError(f"{capsule['id']}: receipt capsule identity mismatch")
    if receipt.get("provider") != capsule["provider"]:
        raise SessionError(f"{capsule['id']}: receipt provider identity mismatch")
    if receipt.get("manifest_sha256") != manifest_sha256:
        raise SessionError(f"{capsule['id']}: receipt manifest identity mismatch")
    verdict = receipt.get("verdict")
    if verdict not in CAPSULE_VERDICTS:
        raise SessionError(f"{capsule['id']}: invalid receipt verdict {verdict!r}")
    if receipt.get("mutating") is not capsule.get("mutating"):
        raise SessionError(f"{capsule['id']}: mutating contract drift")
    if receipt.get("cleanup_required") is not capsule.get("cleanup_required"):
        raise SessionError(f"{capsule['id']}: cleanup contract drift")
    for field in (
        "cleanup_satisfied",
        "platform_healthy",
        "authority_satisfied",
        "resource_guardrail_satisfied",
    ):
        if not isinstance(receipt.get(field), bool):
            raise SessionError(f"{capsule['id']}: receipt missing boolean {field}")
    if receipt.get("provider_probe") != provider.get("probe"):
        raise SessionError(f"{capsule['id']}: provider probe identity drift")
    return CapsuleOutcome(
        capsule_id=capsule["id"],
        verdict=verdict,
        mutating=capsule["mutating"],
        cleanup_required=capsule["cleanup_required"],
        cleanup_satisfied=receipt["cleanup_satisfied"],
        platform_healthy=receipt["platform_healthy"],
        authority_satisfied=receipt["authority_satisfied"],
        resource_guardrail_satisfied=receipt["resource_guardrail_satisfied"],
    )


def not_executed_receipt(
    capsule: dict[str, Any],
    provider: dict[str, Any],
    manifest_sha256: str,
    reason: str,
) -> dict[str, Any]:
    return {
        "schema": RECEIPT_SCHEMA,
        "capsule_id": capsule["id"],
        "provider": capsule["provider"],
        "provider_probe": provider.get("probe"),
        "manifest_sha256": manifest_sha256,
        "verdict": "NOT_EXECUTED",
        "mutating": capsule["mutating"],
        "cleanup_required": capsule["cleanup_required"],
        "cleanup_satisfied": True,
        "platform_healthy": True,
        "authority_satisfied": True,
        "resource_guardrail_satisfied": True,
        "reason": reason,
    }


def harness_failure_receipt(
    capsule: dict[str, Any],
    provider: dict[str, Any],
    manifest_sha256: str,
    detail: str,
) -> dict[str, Any]:
    return {
        "schema": RECEIPT_SCHEMA,
        "capsule_id": capsule["id"],
        "provider": capsule["provider"],
        "provider_probe": provider.get("probe"),
        "manifest_sha256": manifest_sha256,
        "verdict": "HARNESS_FAILURE",
        "mutating": capsule["mutating"],
        "cleanup_required": capsule["cleanup_required"],
        "cleanup_satisfied": not capsule["mutating"],
        "platform_healthy": False,
        "authority_satisfied": True,
        "resource_guardrail_satisfied": True,
        "reason": detail,
    }


def run_executor(command, timeout_seconds, *, on_heartbeat=None, heartbeat_seconds=30):
    if timeout_seconds is None and on_heartbeat is None:
        return subprocess.run(command, text=True, capture_output=True, check=False)
    if os.name != "posix" or (timeout_seconds is not None and timeout_seconds <= 0):
        raise SessionError("instrumented executor requires bounded POSIX process ownership")
    if (isinstance(heartbeat_seconds, bool) or
            not isinstance(heartbeat_seconds, (int, float)) or
            not math.isfinite(heartbeat_seconds) or heartbeat_seconds <= 0):
        raise SessionError("invalid executor heartbeat interval")
    # Keep one owned process group; never capture a child's raw secret-bearing
    # stdout/stderr. These heartbeats only prove a locally observed live child.
    with subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          start_new_session=True) as proc:
        started = time.monotonic()
        next_heartbeat = started + heartbeat_seconds
        deadline = (started + timeout_seconds) if timeout_seconds is not None else None
        try:
            while True:
                now = time.monotonic()
                if deadline is not None and now >= deadline:
                    raise subprocess.TimeoutExpired(command, timeout_seconds)
                wait = max(0.001, next_heartbeat - now)
                if deadline is not None:
                    wait = max(0.001, min(wait, deadline - now))
                try:
                    code = proc.wait(timeout=wait)
                    return subprocess.CompletedProcess(command, code)
                except subprocess.TimeoutExpired:
                    now = time.monotonic()
                    if deadline is not None and now >= deadline:
                        raise subprocess.TimeoutExpired(command, timeout_seconds)
                    if proc.poll() is None and now >= next_heartbeat:
                        if on_heartbeat is not None:
                            on_heartbeat(now - started)
                        next_heartbeat = now + heartbeat_seconds
        except BaseException:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            raise


def execute_capsule(
    executor: pathlib.Path,
    capsule: dict[str, Any],
    provider: dict[str, Any],
    manifest_sha256: str,
    context: pathlib.Path,
    receipt_path: pathlib.Path,
    *,
    timeout_seconds: float | None = None,
    telemetry: EventStream | None = None,
    heartbeat_seconds: float = 30.0,
) -> dict[str, Any]:
    if receipt_path.exists() or receipt_path.is_symlink():
        raise SessionError(f"{capsule['id']}: receipt path already exists; refusing replay")
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
        descriptor_path = pathlib.Path(handle.name)
        json.dump(
            {
                "schema": "truenas-capsule-dispatch/v1",
                "manifest_sha256": manifest_sha256,
                "capsule": capsule,
                "provider": provider,
            },
            handle,
            indent=2,
            sort_keys=True,
        )
        handle.write("\n")
    try:
        cp = run_executor(
            [
                *([sys.executable] if executor.suffix == ".py" else []),
                str(executor),
                "--capsule",
                str(descriptor_path),
                "--context",
                str(context),
                "--out",
                str(receipt_path),
            ],
            timeout_seconds,
            on_heartbeat=(lambda elapsed: telemetry.heartbeat(capsule["id"], elapsed)) if telemetry else None,
            heartbeat_seconds=heartbeat_seconds,
        )
        if receipt_path.is_file():
            receipt = load_json(receipt_path)
            receipt["executor_returncode"] = cp.returncode
            return receipt
        return harness_failure_receipt(
            capsule,
            provider,
            manifest_sha256,
            f"executor exited {cp.returncode} without receipt",
        )
    except subprocess.TimeoutExpired:
        receipt = harness_failure_receipt(capsule, provider, manifest_sha256,
                                          "capsule process deadline exceeded; outcome uncertain")
        receipt["timed_out"] = True
        return receipt
    finally:
        descriptor_path.unlink(missing_ok=True)


def run_session(
    manifest_path: pathlib.Path,
    targets_path: pathlib.Path,
    providers_path: pathlib.Path,
    executor: pathlib.Path,
    context: pathlib.Path,
    out_dir: pathlib.Path,
    *,
    capsule_gate=None,
    event_policy: EventPolicy | None = None,
    correlation: Correlation | None = None,
    final_receipt_path: pathlib.Path | None = None,
) -> dict[str, Any]:
    validated = validate_manifest(manifest_path, targets_path, providers_path)
    manifest = load_json(manifest_path)
    if (manifest.get("manifest_sha256") != validated["manifest_sha256"]
            or manifest_digest(manifest) != validated["manifest_sha256"]):
        raise SessionError("session manifest changed after validation")
    providers = provider_map(providers_path)
    ordered = stable_topological_capsules(manifest["capsules"])
    try:
        out_dir.mkdir(parents=True, exist_ok=False)
    except FileExistsError as exc:
        raise SessionError("receipt directory already exists; refusing session replay") from exc

    events = EventStream(out_dir / "events.ndjson", session_id=validated["session_id"],
                         manifest_sha256=validated["manifest_sha256"],
                         policy=event_policy, correlation=correlation)
    try:
        receipts: list[dict[str, Any]] = []
        outcomes: dict[str, CapsuleOutcome] = {}
        stop_reason: str | None = None
        stop_classification: str | None = None

        events.emit("telemetry.policy_effective", "observation")
        events.emit("execution.session_started", "execution", status="RUNNING")
        for capsule in ordered:
            events.emit("dispatch.capsule_selected", "dispatch", capsule_id=capsule["id"])
            events.emit("dispatch.capsule_prepared", "dispatch", capsule_id=capsule["id"], mandatory=False)
            provider = providers[capsule["provider"]]
            receipt_path = out_dir / f"{capsule['id']}.json"

            if stop_reason is not None:
                receipt = not_executed_receipt(
                    capsule,
                    provider,
                    validated["manifest_sha256"],
                    f"session stopped: {stop_classification}: {stop_reason}",
                )
                receipt["diagnostic_code"] = "UPSTREAM_SESSION_STOP"
                receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                receipts.append(receipt)
                events.emit("dispatch.capsule_skipped", "dispatch", capsule_id=capsule["id"], status="NOT_EXECUTED")
                continue

            failed_dependencies = [
                dep
                for dep in capsule.get("dependencies") or []
                if dep not in outcomes or outcomes[dep].verdict != "SUPPORTED"
            ]
            if failed_dependencies:
                receipt = not_executed_receipt(
                    capsule,
                    provider,
                    validated["manifest_sha256"],
                    "unsatisfied dependencies: " + ", ".join(failed_dependencies),
                )
                receipt["diagnostic_code"] = "DEPENDENCY_NOT_SUPPORTED"
                receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                receipts.append(receipt)
                outcomes[capsule["id"]] = validate_capsule_receipt(
                    receipt, capsule, provider, validated["manifest_sha256"]
                )
                events.emit("dispatch.dependency_skipped", "dispatch", capsule_id=capsule["id"], status="NOT_EXECUTED")
                continue

            events.emit("execution.capsule_started", "execution", capsule_id=capsule["id"], status="RUNNING")
            if capsule_gate is None:
                receipt = execute_capsule(
                    executor, capsule, provider, validated["manifest_sha256"],
                    context, receipt_path, telemetry=events,
                    heartbeat_seconds=events.policy.heartbeat_seconds,
                )
            else:
                receipt = capsule_gate(
                    executor, capsule, provider, validated["manifest_sha256"], context, receipt_path,
                )
            receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            events.emit("observation.receipt_recorded", "observation", capsule_id=capsule["id"])
            outcome = validate_capsule_receipt(
                receipt, capsule, provider, validated["manifest_sha256"]
            )
            receipts.append(receipt)
            outcomes[capsule["id"]] = outcome
            events.emit("reconciliation.capsule_classified", "reconciliation", capsule_id=capsule["id"], status=outcome.verdict)
            if outcome.cleanup_required:
                # The receipt is provider-reported; this event is NOT independent
                # teardown verification or release/host acceptance.
                events.emit("retirement.cleanup_report_observed", "retirement",
                            capsule_id=capsule["id"],
                            status="REPORTED" if outcome.cleanup_satisfied else "NOT_PROVEN")
            decision = decide_after_capsule(outcome)
            if not decision.continue_mutation:
                stop_reason = decision.reason
                stop_classification = decision.session_classification

        executed_outcomes = [
            outcomes[c["id"]]
            for c in ordered
            if c["id"] in outcomes and outcomes[c["id"]].verdict != "NOT_EXECUTED"
        ]
        classification = stop_classification or finalize_session(executed_outcomes)
        events.emit("reconciliation.session_classified", "reconciliation", status=classification)
        result = {
            "schema": SESSION_SCHEMA,
            "session_id": validated["session_id"],
            "version": validated["version"],
            "manifest_sha256": validated["manifest_sha256"],
            "classification": classification,
            "session_clean": classification == "SESSION_CLEAN",
            "capsules": receipts,
            "product_acceptance_inferred": False,
        }
        if final_receipt_path is not None:
            # Distinguish an in-memory classification from a committed CLI
            # receipt. An O&M event is not product acceptance or an effect proof.
            with final_receipt_path.open("x", encoding="utf-8") as handle:
                handle.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            events.emit("reconciliation.session_receipt_committed", "reconciliation",
                        status=classification)
        return result
    except BaseException:
        # Preserve the first failure. Never infer completion from an event.
        try:
            events.emit("reconciliation.session_interrupted", "reconciliation", status="UNCERTAIN")
        except (OSError, ValueError):
            pass
        raise
    finally:
        events.close()


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--manifest", type=pathlib.Path, required=True)
    p.add_argument("--targets", type=pathlib.Path, default=pathlib.Path("config/truenas-rdte-targets.json"))
    p.add_argument("--providers", type=pathlib.Path, default=pathlib.Path("config/truenas-capsule-providers.json"))
    p.add_argument("--executor", type=pathlib.Path, required=True)
    p.add_argument("--context", type=pathlib.Path, required=True)
    p.add_argument("--out-dir", type=pathlib.Path, required=True)
    p.add_argument("--out", type=pathlib.Path, required=True)
    p.add_argument("--event-verbosity", choices=("minimal", "normal", "verbose"), default="normal")
    p.add_argument("--log-level", choices=("quiet", "error", "info", "debug"), default="error")
    p.add_argument("--heartbeat-verbosity", choices=("minimal", "normal", "verbose"), default="normal")
    p.add_argument("--heartbeat-seconds", type=float, default=30.0)
    p.add_argument("--event-min-interval-seconds", type=float, default=0.0)
    p.add_argument("--log-min-interval-seconds", type=float, default=0.0)
    p.add_argument("--trace-id")
    p.add_argument("--work-id")
    p.add_argument("--delegation-id")
    p.add_argument("--assignment-id")
    p.add_argument("--attempt-id")
    a = p.parse_args()
    try:
        if a.out.exists() or a.out.is_symlink():
            raise SessionError("session receipt already exists; refusing replay")
        policy = EventPolicy(a.event_verbosity, a.log_level, a.heartbeat_verbosity,
                             a.heartbeat_seconds, a.event_min_interval_seconds,
                             a.log_min_interval_seconds)
        correlation = Correlation(a.trace_id, a.work_id, a.delegation_id, a.assignment_id, a.attempt_id)
        result = run_session(a.manifest, a.targets, a.providers, a.executor, a.context, a.out_dir,
                             event_policy=policy, correlation=correlation, final_receipt_path=a.out)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (SessionError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
