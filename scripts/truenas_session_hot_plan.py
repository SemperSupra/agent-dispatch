#!/usr/bin/env python3
"""Read-only preparation of the first hot two-capsule TrueNAS proving rep."""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys

import truenas_middleware_litellm_t6_probe as lite
import truenas_middleware_wow_sidecar_t6_probe as wow
from truenas_session_manifest import SessionError, manifest_digest, validate_manifest

ROOT = pathlib.Path(__file__).resolve().parents[1]
VERSION = "26.0.0-BETA.3"
TARGET_PROFILE = "a8ebc533dc84172520eba2237ffeeb52b102dc24"
MIDDLEWARE = "81e1265a86083888ba94a2bdfc02ff5c9c5ef6a3"
SPECS = {
    "litellm-t6": {
        "ref": "4ba12f4a870f9af8a667056f1e2cc32f80f8e2ba",
        "artifact": "litellm-truenas-t6-control",
        "files": {"control.json", "compose.json", "proxy_server_config.yaml", "values.yaml"},
        "app": lite.EXPECTED_APP_NAME, "dataset": lite.EXPECTED_FIXTURE_DATASET,
        "ports": [lite.EXPECTED_GUEST_PORT],
        "probe": "scripts/truenas_middleware_litellm_t6_probe.py",
    },
    "wow-sidecar-t6": {
        "ref": "9ac2eef97581caff5b0de740560c55a778fa3f1c",
        "artifact": "wow-sidecar-truenas-t6-control",
        "files": {"control.json", "compose.json", "candidate.json"},
        "app": wow.EXPECTED_APP_NAME, "dataset": wow.EXPECTED_FIXTURE_DATASET,
        "ports": [],
        "probe": "scripts/truenas_middleware_wow_sidecar_t6_probe.py",
    },
}
AUTHORITY = {"repository": "SemperSupra/agent-dispatch-private", "issue": 480}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_identities(root, expected):
    if root.is_symlink() or not root.is_dir():
        raise SessionError("control root must be a regular directory")
    entries = {p.name: p for p in root.iterdir()}
    if set(entries) != expected:
        raise SessionError("unexpected control bundle file inventory")
    result = {}
    for name, path in sorted(entries.items()):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 4 * 1024 * 1024:
            raise SessionError("control bundle contains an unadmitted file")
        result[name] = digest(path.read_bytes())
    return result


def guest_ports(compose):
    ports = []
    for service in compose["services"].values():
        if service.get("network_mode") == "host":
            raise SessionError("host networking is not admitted for hot pair")
        for port in service.get("ports", []):
            if not isinstance(port, dict) or port.get("protocol", "tcp") != "tcp":
                raise SessionError("unsupported published port shape")
            value = str(port.get("published", ""))
            if not value.isdecimal() or not 1 <= int(value) <= 65535:
                raise SessionError("non-exact guest port")
            ports.append(int(value))
    return sorted(ports)


def prepare_pair(lite_dir, wow_dir, session_id, targets_path, providers_path):
    targets = json.loads(targets_path.read_text(encoding="utf-8"))
    providers = json.loads(providers_path.read_text(encoding="utf-8"))
    if targets.get("schema") != "gha-kvm-truenas-targets/v1" or providers.get("schema") != "truenas-capsule-providers/v1":
        raise SessionError("unexpected registry schema")
    rows = [r for r in targets["targets"] if r["version"] == VERSION]
    if len(rows) != 1 or rows[0].get("foundry_profile_blob") != TARGET_PROFILE or rows[0].get("middleware_commit") != MIDDLEWARE:
        raise SessionError("exact target profile drift")
    if lite.EXPECTED_VERSION != "TrueNAS-" + VERSION or wow.EXPECTED_VERSION != "TrueNAS-" + VERSION:
        raise SessionError("probe target version drift")
    if lite.EXPECTED_FOUNDRY_REF != SPECS["litellm-t6"]["ref"]:
        raise SessionError("LiteLLM producer identity drift")
    capsules = []
    bindings = []
    for provider_id, directory in (("litellm-t6", lite_dir), ("wow-sidecar-t6", wow_dir)):
        spec = SPECS[provider_id]
        rows = [r for r in providers["providers"] if r["id"] == provider_id]
        if len(rows) != 1 or rows[0].get("probe") != spec["probe"] or rows[0].get("control_artifact") != spec["artifact"]:
            raise SessionError("provider registry binding drift")
        files = file_identities(directory, spec["files"])
        if provider_id == "litellm-t6":
            control, compose, _, _ = lite.load_control(directory)
            if control["artifacts"]["values_sha256"] != files["values.yaml"]:
                raise SessionError("LiteLLM values bytes drift")
        else:
            control, compose = wow.load_control(directory, spec["ref"])
            if control["candidate"]["manifest_sha256"] != files["candidate.json"]:
                raise SessionError("WOW candidate bytes drift")
        if control.get("foundry_ref") != spec["ref"] or control["runtime"]["app_name"] != spec["app"]:
            raise SessionError("control identity drift")
        if guest_ports(compose) != spec["ports"]:
            raise SessionError("actual guest port set differs from planned ports")
        if file_identities(directory, spec["files"]) != files:
            raise SessionError("bundle changed during validation")
        bundle_sha = digest(json.dumps(files, sort_keys=True, separators=(",", ":")).encode())
        capsules.append({
            "schema": "truenas-capsule/v1", "id": provider_id + "-hot",
            "kind": "foundry-product", "provider": provider_id,
            "authority": {"repository": "SemperSupra/truenas-app-foundry-private", "issue": 282},
            "exact": {"foundry_producer_ref": spec["ref"], "foundry_bundle_sha256": bundle_sha,
                      "truenas_target_profile_blob": TARGET_PROFILE, "middleware_commit": MIDDLEWARE},
            "namespace": spec["app"], "ports": spec["ports"],
            "requirements": ["apps", "zfs-pool"],
            "resources": {"memory_mib": 2048, "download_mib": 1024, "estimated_minutes": 8},
            "phases": {"setup": True, "apply": True, "verify": True, "cleanup": True},
            "oracle": "existing provider-specific oracle plus independent session membrane",
            "receipt_contract": "truenas-capsule-execution/v1",
            "retry_policy": "none", "mutating": True, "cleanup_required": True, "dependencies": [],
        })
        bindings.append({"provider": provider_id, "artifact": spec["artifact"],
                         "foundry_ref": spec["ref"], "files_sha256": files,
                         "bundle_sha256": bundle_sha, "app": spec["app"], "dataset": spec["dataset"],
                         "guest_tcp_ports": spec["ports"]})
    if len({b["app"] for b in bindings}) != 2 or len({b["dataset"] for b in bindings}) != 2:
        raise SessionError("provider ownership collision")
    doc = {"schema": "truenas-session/v1", "session_id": session_id, "version": VERSION,
           "authority": AUTHORITY, "pool": {"name": "rdtepool", "data_disks": 2},
           "budget": {"guest_memory_mib": 10240 if session_id == "tn-hot-pair-10g-20261211-002" else 8192,
                      "download_mib": 2048, "timeout_minutes": 45},
           "capsules": capsules}
    doc["manifest_sha256"] = manifest_digest(doc)
    return {"schema": "truenas-hot-pair-plan/v1", "classification": "PREPARED_NOT_ADMITTED",
            "native_launch_authorized": False, "runtime_executed": False,
            "budget_is_estimate": True, "manifest": doc, "bindings": bindings}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--litellm-control", type=pathlib.Path, required=True)
    p.add_argument("--wow-control", type=pathlib.Path, required=True)
    p.add_argument("--session-id", required=True)
    p.add_argument("--out-dir", type=pathlib.Path, required=True)
    a = p.parse_args()
    try:
        targets = ROOT / "config/truenas-rdte-targets.json"
        providers = ROOT / "config/truenas-capsule-providers.json"
        plan = prepare_pair(a.litellm_control, a.wow_control, a.session_id, targets, providers)
        a.out_dir.mkdir(parents=True, exist_ok=False)
        manifest_path = a.out_dir / "manifest.json"
        manifest_path.write_text(json.dumps(plan["manifest"], indent=2, sort_keys=True) + "\n", encoding="utf-8")
        validate_manifest(manifest_path, targets, providers)
        (a.out_dir / "plan.json").write_text(json.dumps(plan, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print("PREPARED_NOT_ADMITTED: two distinct exact control bundles; no native guest launched")
        return 0
    except (SessionError, RuntimeError, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"hot pair preparation refused: {type(exc).__name__}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
