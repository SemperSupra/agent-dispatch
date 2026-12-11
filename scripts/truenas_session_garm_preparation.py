"""Prepare one held exact-target provider binding, never register or launch it."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from truenas_session_garm_census import VERSION, SYSTEM_VERSION, PROVIDER, APP, DATASET, FOUNDRY_REF
from truenas_session_manifest import SessionError

ROOT = Path(__file__).resolve().parents[1]
FOUNDRY_SUCCESSOR = "60fe07b91ecc8fb24c640aba09360a6371847bb4"
SOURCE_DIR = "tools/rdte/vendor/truenas-kvm/scripts/"
PROBE_FILE = "truenas_middleware_garm_f0_f5_strict_probe.py"
HELPER_FILE = "garm_f0f5_strict_observation.py"
SOURCE_BLOBS = {PROBE_FILE: "a672416bc3937fd4b492ca01162dcccef88e3e32",
                HELPER_FILE: "458e9b17f7367420d0883fff5f7ce3f89760bb9e"}
TARGET_BLOB = "cccf012e251fcce414fa7faaec7d7d13a3ebce06"
REGISTRY_BLOB = "58a5ef457e1e86c7b8b15421dbd6da3d1c2d7623"
APPLIANCE = "sha256:422d1e14ca7477dc043d0e40d2bdf3bddde8041eadee88d8fa7526632d74ae95"
MIDDLEWARE = "244b717370fe35fb9eefc3096acfbc25f12b57b6"
PROFILE = ".foundry/truenas-compatibility/25.04.2.6-materialization.json"
PROFILE_BLOB = "631467044411c96a0fe6d361688b99a794f07c80"
CONTROL = {"artifact_id": 16502897499, "artifact_name": "garm-truenas-f0-f5-control",
           "foundry_ref": FOUNDRY_REF,
           "archive_sha256": "236c5727df26c44d89f1022b845d0b3774f7c9746628aad61f6afadeaa250375",
           "control_sha256": "45612dcb24ff2a1a0724eb0fd14cc9940f960f081068bcd07f3aabac0ebae344"}
LEGACY = {"id":"garm-t6","kind":"foundry-product","product":"garm",
          "probe":"scripts/truenas_middleware_garm_t6_probe.py",
          "control_artifact":"garm-truenas-t6-control","existing_selector":"garm"}


def blob(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()


def exact_file(path, expected):
    if path.is_symlink() or not path.is_file():
        raise SessionError("EXACT_SOURCE_FILE_UNVERIFIED")
    with path.open("rb") as file:
        data = file.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024 or blob(data) != expected:
        raise SessionError("EXACT_SOURCE_BLOB_UNVERIFIED")
    return data


def prepare(foundry_root, target_file, registry_file):
    target_bytes = exact_file(target_file, TARGET_BLOB)
    registry_bytes = exact_file(registry_file, REGISTRY_BLOB)
    target_registry = json.loads(target_bytes)
    targets = [row for row in target_registry["targets"] if row["version"] == VERSION]
    if len(targets) != 1 or any(targets[0].get(k) != v for k,v in {
            "system_version": SYSTEM_VERSION, "middleware_commit": MIDDLEWARE,
            "foundry_profile": PROFILE, "foundry_profile_blob": PROFILE_BLOB}.items()):
        raise SessionError("TARGET_PROFILE_UNVERIFIED")
    registry = json.loads(registry_bytes)
    providers = registry["providers"]
    if ([r for r in providers if r["id"] == "garm-t6"] != [LEGACY]
            or any(r["id"] == PROVIDER or r.get("existing_selector") == "garm-controller-f0f5" for r in providers)):
        raise SessionError("PROVIDER_BINDING_COLLISION")
    for filename, expected in SOURCE_BLOBS.items():
        exact_file(foundry_root / SOURCE_DIR / filename, expected)
    # This row is an inert proposal in a receipt, not a registry or dispatch object.
    proposed = {"id": PROVIDER, "kind": "foundry-product", "product": "garm",
                "probe": "scripts/" + PROBE_FILE, "control_artifact": CONTROL["artifact_name"],
                "existing_selector": "garm-controller-f0f5"}
    return {
        "schema": "truenas-garm-provider-preparation/v1",
        "classification": "PREPARED_NOT_ADMITTED",
        "proposed_provider": proposed, "source_commit": FOUNDRY_SUCCESSOR,
        "source_git_blobs": SOURCE_BLOBS, "target_registry_git_blob": TARGET_BLOB,
        "provider_registry_git_blob": REGISTRY_BLOB, "legacy_provider_preserved": True,
        "target": VERSION, "middleware_commit": MIDDLEWARE, "profile_path": PROFILE,
        "profile_git_blob": PROFILE_BLOB, "appliance": APPLIANCE,
        "control_reference": CONTROL, "control_bytes_reverified_in_this_step": False,
        "owned_resources": {"app": APP, "dataset": DATASET, "guest_tcp_port": 30880},
        "resource_budget": None, "manifest_sha256": None,
        "shared_provider_registered": False, "native_launch_authorized": False,
        "release_authority": False,
        "blockers": ["reviewed source intake and exact context integration", "trusted scoped census and independent full membrane",
                     "measured target-specific resource budget and port exclusivity", "coordinator admission and frozen manifest"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--foundry-root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    receipt = prepare(args.foundry_root, ROOT/"config/truenas-rdte-targets.json", ROOT/"config/truenas-capsule-providers.json")
    args.out.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    print(receipt["classification"])


if __name__ == "__main__":
    main()
