#!/usr/bin/env python3
"""Narrow direct-GHA native hot-pair binding; no independent guest launcher."""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys
import time

from truenas_session_hot_binding import read_plan, verify_pair, bind_context
from truenas_session_hot_plan import ROOT, VERSION
from truenas_session_hot_gate import HotPairGate
from truenas_session_manifest import SessionError
import truenas_session_runner as runner

TARGETS = ROOT / "config/truenas-rdte-targets.json"
PROVIDERS = ROOT / "config/truenas-capsule-providers.json"
ADMISSION = ROOT / "config/truenas-hot-pair-native-admission.json"
MANIFEST_SHA = "0458fde034f240220b5e051b8c0e4ab992c9effe7fbd18300df99ef29eb2b30b"
REQUEST_ID = "tn-hot-pair-10g-20261211-002"
OBSERVER = ROOT / "scripts/truenas_session_hot_native_observe.py"
EXECUTOR = ROOT / "scripts/truenas_existing_probe_capsule_executor.py"
FLOORS = {"host_memory_bytes": 3 * 2**30, "host_storage_bytes": 8 * 2**30,
          "guest_memory_bytes": 2 * 2**30, "guest_storage_bytes": 2**30}


def read_object(path, limit=256 * 1024):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise SessionError("invalid bounded evidence file")
    raw = path.read_bytes()
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise SessionError("expected evidence object")
    return obj, hashlib.sha256(raw).hexdigest()


def validate_predecessor(report):
    if (report.get("schema") != "truenas-hot-native-direct-run/v1"
            or report.get("request_id") != "tn-hot-native-observe-20261211-001"
            or report.get("run_id") != "48745329679"
            or report.get("attempt") != 1
            or report.get("harness_exit") != 0
            or report.get("runtime") != "stock"
            or report.get("product_capsules_executed") is not False):
        raise SessionError("predecessor execution identity or result mismatch")
    harness = report.get("harness") or {}
    target = harness.get("target") or {}
    if (harness.get("classification") != "SUPPORTED" or harness.get("oracleSatisfied") is not True
            or harness.get("phase") != "hot-native-observation"
            or target.get("version") != VERSION or target.get("rung") != "T5"):
        raise SessionError("predecessor native observation not qualified")
    for name in ("vendor_iso_digest", "installed_middleware_authenticated", "data_pool_created",
                 "apps_runtime_exercised", "app_lifecycle_exercised"):
        if (harness.get("oracles") or {}).get(name) is not True:
            raise SessionError("predecessor substrate oracle missing")
    host = harness.get("hot_native_host_observation") or {}
    guest = harness.get("hot_native_guest_observation") or {}
    memory = guest.get("memory") or {}
    if (host.get("qmp_peer_verified") is not True or host.get("kvm_enabled") is not True
            or host.get("qemu_cgroup_placement_proven") is not True
            or guest.get("classification") != "NATIVE_OBSERVATION_SUPPORTED_NOT_ADMITTED"
            or memory.get("event_transport_identity_bound") is not True
            or memory.get("post_subscription_event_observed") is not True
            or memory.get("subscription_unsubscribe_acknowledged") is not True):
        raise SessionError("predecessor independent witnesses missing")
    for phase in ("installer-retire", "installed-retire"):
        row = report.get(phase) or {}
        if any(row.get(k) is not True for k in ("ok", "peer_verified", "quit_acknowledged",
                                                "process_exited", "socket_absent")) or row.get("forced_retirement"):
            raise SessionError("predecessor retirement unverified")
    return host


def admission_check(predecessor_path, plan_path, lite_dir, wow_dir, *, policy_path=ADMISSION):
    policy, _ = read_object(policy_path)
    if (policy.get("schema") != "truenas-hot-native-pair-admission/v1"
            or policy.get("state") != "ADMITTED"
            or policy.get("request_id") != REQUEST_ID):
        raise SessionError("native pair remains held pending accepted predecessor evidence")
    if policy.get("manifest_sha256") != MANIFEST_SHA or policy.get("floors") != FLOORS:
        raise SessionError("reviewed manifest or resource envelope drift")
    report, sha = read_object(predecessor_path)
    if sha != policy.get("predecessor_report_sha256"):
        raise SessionError("predecessor report digest mismatch")
    host = validate_predecessor(report)
    observed_guest = report["harness"]["hot_native_guest_observation"]
    measurements = {"host_memory_bytes": host.get("effective_available_memory_bytes"),
                    "host_storage_bytes": host.get("state_filesystem_free_bytes"),
                    "guest_memory_bytes": observed_guest["memory"].get("guest_available_memory_bytes"),
                    "guest_storage_bytes": observed_guest["after"].get("guest_available_storage_bytes")}
    if any(type(value) is not int or value < FLOORS[key] for key, value in measurements.items()):
        raise SessionError("predecessor did not establish candidate resource floors")
    runtime_sha = host.get("runtime_executable_sha256")
    if not isinstance(runtime_sha, str) or len(runtime_sha) != 64 or any(c not in "0123456789abcdef" for c in runtime_sha):
        raise SessionError("predecessor executable identity missing")
    plan = verify_pair(read_plan(plan_path), lite_dir, wow_dir, TARGETS, PROVIDERS)
    if plan["manifest"]["manifest_sha256"] != MANIFEST_SHA:
        raise SessionError("exact prepared pair manifest drift")
    return plan, runtime_sha


def checked_json(command, *, timeout):
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode:
        raise SessionError("native observation subprocess did not complete successfully")
    obj = json.loads(result.stdout)
    if not isinstance(obj, dict):
        raise SessionError("native observation did not return an object")
    return obj


def run_pair(args, plan, runtime_sha):
    selection, _ = read_object(args.selection)
    if selection.get("profile") != "stock" or selection.get("executable_sha256") != runtime_sha:
        raise SessionError("running candidate runtime differs from qualified predecessor")
    if args.deadline <= time.monotonic() + 180:
        raise SessionError("insufficient campaign time")
    context = bind_context(plan, args.litellm_control, args.wow_control,
                           args.port, args.tls, args.lite_host_port, args.password_file)
    args.state.mkdir(mode=0o700, exist_ok=False)
    manifest_path = args.state / "manifest.json"
    context_path = args.state / "context.json"
    manifest_path.write_text(json.dumps(plan["manifest"]))
    context_path.write_text(json.dumps(context))
    context_path.chmod(0o600)
    host_cmd = ["sudo", "-n", sys.executable, str(OBSERVER), "process",
                "--session", str(args.qmp_session), "--selection", str(args.selection),
                "--middleware-port", str(args.port), "--lite-host-port", str(args.lite_host_port)]
    if args.tls:
        host_cmd.append("--middleware-tls")
    guest_cmd = [sys.executable, str(OBSERVER), "guest", "--port", str(args.port),
                 "--password-file", str(args.password_file)]
    if args.tls:
        guest_cmd.append("--tls")

    observations = []

    def capture():
        if args.deadline - time.monotonic() <= 150:
            raise SessionError("observation reserve exhausted")
        # Revalidate the exact prepared controls before every gated observation.
        verify_pair(plan, args.litellm_control, args.wow_control, TARGETS, PROVIDERS)
        host = checked_json(host_cmd, timeout=30)
        guest = checked_json(guest_cmd, timeout=120)
        if (host.get("runtime_executable_sha256") != runtime_sha
                or host.get("forwarding_verified") is not True
                or guest.get("classification") != "NATIVE_OBSERVATION_SUPPORTED_NOT_ADMITTED"):
            raise SessionError("independent native observation refused")
        snapshot = {"host": host, "guest_memory": guest["memory"], "observation": guest["after"]}
        observations.append(snapshot)
        return snapshot

    started = time.monotonic()
    baseline = capture()
    gate = HotPairGate(expected_manifest_sha256=MANIFEST_SHA, baseline=baseline, capture=capture,
                       floors=FLOORS, deadline=args.deadline, reserve_seconds=180)
    result = runner.run_session(manifest_path, TARGETS, PROVIDERS, EXECUTOR, context_path,
                                args.state / "receipts", capsule_gate=gate)
    # Retain minimized verdicts only. Raw provider output stays in disposable state.
    rows = []
    for row in result["capsules"]:
        rows.append({k: row.get(k) for k in ("capsule_id", "provider", "verdict", "provider_verdict",
                     "cleanup_satisfied", "platform_healthy", "authority_satisfied",
                     "resource_guardrail_satisfied", "gate_pre", "gate_post", "timed_out",
                     "executor_returncode", "capsule_elapsed_seconds")})
    return {"schema": "truenas-hot-native-pair-result/v1", "manifest_sha256": MANIFEST_SHA,
            "classification": result["classification"], "capsules": rows,
            "both_supported": len(rows) == 2 and result["session_clean"]
                              and all(row["verdict"] == "SUPPORTED" for row in rows),
            "observations": observations, "elapsed_seconds": round(time.monotonic() - started, 3),
            "product_acceptance_inferred": False, "runtime": "stock",
            "source_sample_age_proven": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("prepared-plan", "litellm-control", "wow-control", "predecessor"):
        p.add_argument("--" + name, type=pathlib.Path, required=True)
    p.add_argument("--check-only", action="store_true")
    for name in ("state", "selection", "qmp-session", "password-file"):
        p.add_argument("--" + name, type=pathlib.Path)
    p.add_argument("--port", type=int)
    p.add_argument("--lite-host-port", type=int)
    p.add_argument("--tls", action="store_true")
    p.add_argument("--deadline", type=float)
    a = p.parse_args()
    try:
        plan, runtime_sha = admission_check(a.predecessor, a.prepared_plan,
                                          a.litellm_control, a.wow_control)
        if a.check_only:
            print("REVIEWED_PAIR_PREFLIGHT_PASS")
            return 0
        if any(getattr(a, k) is None for k in ("state", "selection", "qmp_session",
                  "password_file", "port", "lite_host_port", "deadline")):
            raise SessionError("missing owned native harness context")
        result = run_pair(a, plan, runtime_sha)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["both_supported"] else 2
    except Exception as exc:
        # Never publish credential paths, raw middleware errors, or command output.
        print(json.dumps({"schema": "truenas-hot-native-pair-result/v1",
                          "classification": "PAIR_REFUSED_OR_INCOMPLETE",
                          "error_type": type(exc).__name__}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
