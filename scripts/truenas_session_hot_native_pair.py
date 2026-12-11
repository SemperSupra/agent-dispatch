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

from truenas_session_hot_binding import (read_plan, verify_pair, bind_context,
                                         verify_doe_candidate, bind_doe_candidate)
from truenas_session_hot_plan import ROOT, VERSION
from truenas_session_hot_gate import HotPairGate, resource_witness, DIAGNOSTIC_CODES
from truenas_session_manifest import (SessionError, REVERSE_ID, REVERSE_SHA,
                                       REVERSE_POLICY, REVERSE_POLICY_PATH,
                                       REVERSE_REFERENCE_SHA, reverse_memory_admitted,
                                       COLD_REFERENCE_SHA, COLD_ARMS, COLD_POLICY_PATH,
                                       cold_policy, cold_memory_admitted)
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


def validate_pair_reference(report, *, reversed_reference=False):
    """Review only either exact completed stock reference, never a generic green job."""
    request_id = REVERSE_ID if reversed_reference else REQUEST_ID
    run_id = "48759102482" if reversed_reference else "48749472643"
    expected_sha = REVERSE_SHA if reversed_reference else MANIFEST_SHA
    if reversed_reference and (report.get("experiment_arm") != "hot-reversed"
            or report.get("reference_report_sha256") != REVERSE_REFERENCE_SHA):
        raise SessionError("reversed reference lineage mismatch")
    if (report.get("schema") != "truenas-hot-native-pair-direct-run/v1"
            or report.get("request_id") != request_id or report.get("run_id") != run_id
            or type(report.get("attempt")) is not int or report["attempt"] != 1
            or type(report.get("harness_exit")) is not int or report["harness_exit"] != 0
            or report.get("runtime") != "stock" or report.get("requested_guest_memory_mib") != 10240
            or report.get("product_acceptance_inferred") is not False):
        raise SessionError("reference pair identity mismatch")
    harness = report["harness"]
    result = harness["hot_native_pair_execution"]
    if (harness.get("classification") != "SUPPORTED" or harness.get("oracleSatisfied") is not True
            or harness.get("phase") != "hot-native-pair"
            or harness["target"].get("version") != VERSION or harness["target"].get("rung") != "T6"
            or harness["requested_shape"].get("ram_mib") != 10240
            or harness["requested_shape"].get("vcpus") != 2
            or harness["requested_shape"].get("data_disks") != ["8G", "8G"]
            or harness["requested_shape"].get("boot_disk") != "24G"
            or result.get("manifest_sha256") != expected_sha
            or result.get("classification") != "SESSION_CLEAN"
            or result.get("both_supported") is not True
            or result.get("product_acceptance_inferred") is not False
            or result.get("runtime") != "stock"):
        raise SessionError("reference pair result mismatch")
    for name in ("vendor_iso_digest", "installed_middleware_authenticated", "data_pool_created",
                 "apps_runtime_exercised", "app_lifecycle_exercised"):
        if harness["oracles"].get(name) is not True:
            raise SessionError("reference substrate witness missing")
    rows = result["capsules"]
    expected = ["wow-sidecar-t6", "litellm-t6"] if reversed_reference else ["litellm-t6", "wow-sidecar-t6"]
    if ([row.get("provider") for row in rows] != expected
            or harness["requested_shape"].get("app", {}).get("providers") != expected):
        raise SessionError("reference provider order mismatch")
    for row in rows:
        if (row.get("capsule_id") != row["provider"] + "-hot"
                or row.get("verdict") != "SUPPORTED" or row.get("provider_verdict") != "SUPPORTED"
                or type(row.get("executor_returncode")) is not int or row["executor_returncode"] != 0
                or row.get("timed_out")
                or any(row.get(k) is not True for k in ("authority_satisfied", "cleanup_satisfied",
                           "platform_healthy", "resource_guardrail_satisfied"))):
            raise SessionError("reference capsule evidence incomplete")
        for gate in ("gate_pre", "gate_post"):
            witness = row.get(gate) or {}
            if (witness.get("classification") != "OBSERVATION_CLEAN_NOT_ADMITTED"
                    or any(witness.get(k) is not True for k in ("identity_satisfied",
                        "inventory_residue_free", "platform_healthy", "storage_floor_satisfied",
                        "resource_observations_satisfied"))):
                raise SessionError("reference capsule membrane incomplete")
    runtime = harness["outer_runtime_selection"]
    runtime_sha = runtime.get("executable_sha256")
    if (runtime.get("profile") != "stock" or runtime_sha !=
            "774bfda7b6e41beece5b3abff3568b08b268e0df126eb3b301c1d533a25f2510"):
        raise SessionError("reference runtime drift")
    snapshots = result["observations"]
    if len(snapshots) != 5:
        raise SessionError("reference checkpoint count mismatch")
    identity_keys = ("guest_identity_sha256", "boot_identity_sha256", "pool_identity_sha256",
                     "app_inventory_sha256", "pool_dataset_inventory_sha256", "pool_root_inventory_sha256")
    baseline = snapshots[0]["observation"]
    for snapshot in snapshots:
        obs = snapshot["observation"]
        host = snapshot["host"]
        if (not resource_witness(snapshot, FLOORS)
                or host.get("runtime_executable_sha256") != runtime_sha
                or any(host.get(k) is not True for k in ("qmp_peer_verified", "kvm_enabled", "forwarding_verified"))
                or any(not baseline.get(k) or obs.get(k) != baseline[k] for k in identity_keys)
                or obs.get("version") != "TrueNAS-" + VERSION
                or obs.get("app_count") != 0 or obs.get("pool_root_entry_count") != 0
                or obs.get("pool_dataset_count") != 16
                or any(obs.get(k) is not True for k in ("pool_healthy", "apps_healthy",
                    "owned_dataset_absent", "owned_root_entry_absent"))
                or type(obs.get("guest_available_storage_bytes")) is not int
                or obs["guest_available_storage_bytes"] < FLOORS["guest_storage_bytes"]):
            raise SessionError("reference identity, residue or resource witness refused")
    for phase in ("installer-retire", "installed-retire"):
        row = report.get(phase) or {}
        if any(row.get(k) is not True for k in ("ok", "peer_verified", "quit_acknowledged",
                                                "process_exited", "socket_absent")) or row.get("forced_retirement"):
            raise SessionError("reference retirement unverified")
    return runtime_sha


def admission_check_reverse(predecessor_path, plan_path, lite_dir, wow_dir):
    # Separate fixed policy; checked before reading any plan or allocating state.
    policy, _ = read_object(REVERSE_POLICY_PATH, limit=8192)
    if policy != REVERSE_POLICY:
        raise SessionError("reverse DOE remains held")
    report, sha = read_object(predecessor_path)
    if sha != REVERSE_REFERENCE_SHA:
        raise SessionError("reference report digest mismatch")
    runtime_sha = validate_pair_reference(report)
    plan, _ = verify_doe_candidate(read_plan(plan_path), lite_dir, wow_dir, TARGETS, PROVIDERS)
    if (plan.get("arm") != "hot-reversed" or plan["manifest"]["session_id"] != REVERSE_ID
            or not reverse_memory_admitted(plan["manifest"])):
        raise SessionError("exact reverse DOE manifest not admitted")
    return plan, runtime_sha


def admission_check_cold(arm, predecessor_path, reverse_path, plan_path, lite_dir, wow_dir):
    policy, _ = read_object(COLD_POLICY_PATH, limit=8192)
    if policy != cold_policy(arm):
        raise SessionError("cold DOE remains held")
    forward, forward_sha = read_object(predecessor_path)
    reverse, reverse_sha = read_object(reverse_path)
    if forward_sha != REVERSE_REFERENCE_SHA or reverse_sha != COLD_REFERENCE_SHA:
        raise SessionError("cold reference report digest mismatch")
    runtime = validate_pair_reference(forward)
    if validate_pair_reference(reverse, reversed_reference=True) != runtime:
        raise SessionError("cold reference runtime mismatch")
    if reverse.get("runner_image") != "20261129.29.1" or reverse.get("runner_arch") != "X64":
        raise SessionError("reverse reference runner image drift")
    plan, _ = verify_doe_candidate(read_plan(plan_path), lite_dir, wow_dir, TARGETS, PROVIDERS)
    if plan.get("arm") != arm or not cold_memory_admitted(plan["manifest"]):
        raise SessionError("exact cold DOE manifest not admitted")
    return plan, runtime


def checked_json(command, *, timeout):
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode:
        raise SessionError("native observation subprocess did not complete successfully")
    obj = json.loads(result.stdout)
    if not isinstance(obj, dict):
        raise SessionError("native observation did not return an object")
    return obj


def minimize_capsule_row(row):
    """Keep the original scoped verdict plus bounded diagnostic provenance."""
    projected = {k: row.get(k) for k in ("capsule_id", "provider", "verdict", "provider_verdict",
                 "cleanup_satisfied", "platform_healthy", "authority_satisfied",
                 "resource_guardrail_satisfied", "gate_pre", "gate_post", "timed_out",
                 "executor_returncode", "capsule_elapsed_seconds")}
    code = row.get("diagnostic_code")
    projected["diagnostic_code"] = code if type(code) is str and code in DIAGNOSTIC_CODES else "UNCLASSIFIED"
    rc = row.get("provider_returncode")
    projected["provider_returncode"] = rc if type(rc) is int and -255 <= rc <= 255 else None
    return projected


def run_pair(args, plan, runtime_sha, *, reversed_doe=False, cold_arm=None):
    selection, _ = read_object(args.selection)
    if selection.get("profile") != "stock" or selection.get("executable_sha256") != runtime_sha:
        raise SessionError("running candidate runtime differs from qualified predecessor")
    if args.deadline <= time.monotonic() + 180:
        raise SessionError("insufficient campaign time")
    if cold_arm is not None and (reversed_doe or cold_arm not in COLD_ARMS):
        raise SessionError("ambiguous or unsupported cold comparison")
    manifest_sha = COLD_ARMS[cold_arm][1] if cold_arm else (REVERSE_SHA if reversed_doe else MANIFEST_SHA)
    if plan["manifest"]["manifest_sha256"] != manifest_sha:
        raise SessionError("native execution identity drift")
    if cold_arm or reversed_doe:
        allowed = cold_memory_admitted(plan["manifest"]) if cold_arm else reverse_memory_admitted(plan["manifest"])
        if not allowed or (cold_arm and plan.get("arm") != cold_arm):
            raise SessionError("DOE remains held")
        context = bind_doe_candidate(plan, args.litellm_control, args.wow_control,
                                     TARGETS, PROVIDERS, args.port, args.tls,
                                     args.lite_host_port, args.password_file)
    else:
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
        if cold_arm or reversed_doe:
            allowed = cold_memory_admitted(plan["manifest"]) if cold_arm else reverse_memory_admitted(plan["manifest"])
            if not allowed:
                raise SessionError("DOE admission drift")
            verify_doe_candidate(plan, args.litellm_control, args.wow_control, TARGETS, PROVIDERS)
        else:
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
    gate = HotPairGate(expected_manifest_sha256=manifest_sha, baseline=baseline, capture=capture,
                       floors=FLOORS, deadline=args.deadline, reserve_seconds=180)
    result = runner.run_session(manifest_path, TARGETS, PROVIDERS, EXECUTOR, context_path,
                                args.state / "receipts", capsule_gate=gate)
    # Retain minimized verdicts only. Raw provider output stays in disposable state.
    rows = [minimize_capsule_row(row) for row in result["capsules"]]
    all_supported = (len(rows) == (1 if cold_arm else 2) and result["session_clean"]
                     and all(row["verdict"] == "SUPPORTED" for row in rows)
                     and (not cold_arm or [row["provider"] for row in rows] == [COLD_ARMS[cold_arm][2]])
                     and (not reversed_doe or [row["provider"] for row in rows] ==
                          ["wow-sidecar-t6", "litellm-t6"]))
    return {"schema": "truenas-hot-native-pair-result/v1", "manifest_sha256": manifest_sha,
            "classification": result["classification"], "capsules": rows,
            "all_supported": all_supported,
            "experiment_arm": cold_arm or ("hot-reversed" if reversed_doe else "hot-forward"),
            "both_supported": not cold_arm and all_supported,
            "observations": observations, "elapsed_seconds": round(time.monotonic() - started, 3),
            "product_acceptance_inferred": False, "runtime": "stock",
            "source_sample_age_proven": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("prepared-plan", "litellm-control", "wow-control", "predecessor"):
        p.add_argument("--" + name, type=pathlib.Path, required=True)
    p.add_argument("--check-only", action="store_true")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--reversed-doe", action="store_true")
    mode.add_argument("--cold-doe", choices=tuple(COLD_ARMS))
    p.add_argument("--reverse-reference", type=pathlib.Path)
    for name in ("state", "selection", "qmp-session", "password-file"):
        p.add_argument("--" + name, type=pathlib.Path)
    p.add_argument("--port", type=int)
    p.add_argument("--lite-host-port", type=int)
    p.add_argument("--tls", action="store_true")
    p.add_argument("--deadline", type=float)
    a = p.parse_args()
    try:
        if bool(a.cold_doe) != bool(a.reverse_reference):
            raise SessionError("cold arm and reverse reference must be supplied together")
        if a.cold_doe:
            plan, runtime_sha = admission_check_cold(a.cold_doe, a.predecessor, a.reverse_reference,
                                                    a.prepared_plan, a.litellm_control, a.wow_control)
        else:
            checker = admission_check_reverse if a.reversed_doe else admission_check
            plan, runtime_sha = checker(a.predecessor, a.prepared_plan,
                                        a.litellm_control, a.wow_control)
        if a.check_only:
            print("REVIEWED_PAIR_PREFLIGHT_PASS")
            return 0
        if any(getattr(a, k) is None for k in ("state", "selection", "qmp_session",
                  "password_file", "port", "lite_host_port", "deadline")):
            raise SessionError("missing owned native harness context")
        result = run_pair(a, plan, runtime_sha, reversed_doe=a.reversed_doe, cold_arm=a.cold_doe)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["all_supported"] else 2
    except Exception as exc:
        # Never publish credential paths, raw middleware errors, or command output.
        print(json.dumps({"schema": "truenas-hot-native-pair-result/v1",
                          "classification": "PAIR_REFUSED_OR_INCOMPLETE",
                          "error_type": type(exc).__name__}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
