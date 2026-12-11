#!/usr/bin/env python3
"""Read-only, exact prepared-pair binding for the existing native harness.

This preflight does not create a guest, admit a session, or run product probes.
It binds the two previously exported controls to distinct provider contexts.
"""
from __future__ import annotations

import argparse
import copy
import json
import pathlib
import sys

from truenas_session_hot_plan import ROOT, SPECS, prepare_pair
from truenas_session_manifest import SessionError, manifest_digest


def read_plan(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 128 * 1024:
        raise SessionError("invalid prepared plan file")
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise SessionError("invalid prepared plan shape")
    return doc


def verify_pair(plan, lite_dir, wow_dir, targets, providers):
    if (plan.get("schema") != "truenas-hot-pair-plan/v1"
            or plan.get("classification") != "PREPARED_NOT_ADMITTED"
            or plan.get("native_launch_authorized") is not False
            or plan.get("runtime_executed") is not False):
        raise SessionError("exact prepared-not-admitted plan required")
    manifest = plan.get("manifest")
    if not isinstance(manifest, dict) or manifest_digest(manifest) != manifest.get("manifest_sha256"):
        raise SessionError("prepared manifest identity mismatch")
    lite_real, wow_real = lite_dir.resolve(strict=True), wow_dir.resolve(strict=True)
    if lite_real == wow_real or lite_real in wow_real.parents or wow_real in lite_real.parents:
        raise SessionError("independent provider control directories required")
    expected = prepare_pair(lite_dir, wow_dir, manifest["session_id"], targets, providers)
    if expected != plan:
        raise SessionError("prepared plan does not match exact re-exported controls")
    return expected


def port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise SessionError("invalid forwarding port")
    return value


def bind_context(verified, lite_dir, wow_dir, middleware_port, tls, lite_host_port, password_file):
    """Build the existing per-provider context shape after exact verification.

    The caller owns the ephemeral guest and credential file. This function
    neither reads credential bytes nor establishes actual forwarding ownership.
    """
    if type(tls) is not bool:
        raise SessionError("invalid TLS flag")
    middleware_port = port(middleware_port)
    lite_host_port = port(lite_host_port)
    if middleware_port == lite_host_port:
        raise SessionError("forwarding port collision")
    if password_file.is_symlink() or not password_file.is_file():
        raise SessionError("missing disposable credential file")
    manifest = verified["manifest"]
    by_id = {row["provider"]: row for row in verified["bindings"]}
    if set(by_id) != set(SPECS) or len(verified["bindings"]) != 2:
        raise SessionError("unexpected hot pair provider inventory")
    return {
        "schema": "truenas-capsule-context/v1",
        "host": "127.0.0.1",
        "middleware_port": middleware_port,
        "tls": tls,
        "password_file": str(password_file.resolve(strict=True)),
        "manifest_sha256": manifest["manifest_sha256"],
        "providers": {
            "litellm-t6": {"control_dir": str(lite_dir.resolve(strict=True)),
                           "foundry_commit": by_id["litellm-t6"]["foundry_ref"],
                           "ports": {"service": lite_host_port}},
            "wow-sidecar-t6": {"control_dir": str(wow_dir.resolve(strict=True)),
                               "foundry_commit": by_id["wow-sidecar-t6"]["foundry_ref"],
                               "ports": {}},
        },
        "native_forwarding_observed": False,
        "native_launch_authorized": False,
    }


# Finite preparation-only DOE variants derived from the exact completed hot pair.
# This is not a native admission table; the existing manifest gate remains closed.
DOE_REFERENCE_SHA = "0458fde034f240220b5e051b8c0e4ab992c9effe7fbd18300df99ef29eb2b30b"
DOE_ARMS = {
    "cold-litellm": ((0,), "1071f8655a63e5e8a1c26d789c5758417ad4bffd704006351b2f24c305798e4f"),
    "cold-wow": ((1,), "cd2f9f09722fd0ec25fe06160c7c007983a5e3bafdc816214f896ddcf950eab2"),
    "hot-reversed": ((1, 0), "de90145fe80d87d6ff6128955d5554933e026f709e702b0af7dcd2f7f7362292"),
}


def verify_doe_candidate(candidate, lite_dir, wow_dir, targets, providers):
    """Rebuild the finite held variant from original controls, not user-supplied commands."""
    if not isinstance(candidate, dict) or type(candidate.get("arm")) is not str:
        raise SessionError("invalid DOE candidate")
    arm = candidate["arm"]
    if arm not in DOE_ARMS:
        raise SessionError("unrecognized DOE arm")
    if (candidate.get("classification") != "PREPARED_NOT_ADMITTED"
            or candidate.get("native_launch_authorized") is not False
            or candidate.get("runtime_executed") is not False):
        raise SessionError("DOE candidate must remain held")
    reference = prepare_pair(lite_dir, wow_dir, "tn-hot-pair-10g-20261211-002",
                             targets, providers)
    reference = verify_pair(reference, lite_dir, wow_dir, targets, providers)
    if reference["manifest"]["manifest_sha256"] != DOE_REFERENCE_SHA:
        raise SessionError("DOE reference identity drift")
    indices, expected_sha = DOE_ARMS[arm]
    expected_manifest = copy.deepcopy(reference["manifest"])
    expected_manifest["session_id"] = "tn-doe-10g-" + arm + "-20261211-candidate"
    expected_manifest["capsules"] = [copy.deepcopy(reference["manifest"]["capsules"][i])
                                     for i in indices]
    expected_manifest["manifest_sha256"] = manifest_digest(expected_manifest)
    if expected_manifest["manifest_sha256"] != expected_sha:
        raise SessionError("DOE manifest identity drift")
    expected = {
        "arm": arm, "classification": "PREPARED_NOT_ADMITTED",
        "native_launch_authorized": False, "runtime_executed": False,
        "manifest": expected_manifest,
        "bindings": [copy.deepcopy(reference["bindings"][i]) for i in indices],
    }
    # Canonical JSON comparison also distinguishes true from 1.
    if json.dumps(candidate, sort_keys=True, separators=(",", ":"), allow_nan=False) != json.dumps(
            expected, sort_keys=True, separators=(",", ":"), allow_nan=False):
        raise SessionError("DOE candidate or provider binding drift")
    return expected, reference


def bind_doe_candidate(candidate, lite_dir, wow_dir, targets, providers,
                       middleware_port, tls, lite_host_port, password_file):
    """Project the existing context to the exact held arm; do not admit or execute."""
    verified, reference = verify_doe_candidate(candidate, lite_dir, wow_dir, targets, providers)
    context = bind_context(reference, lite_dir, wow_dir, middleware_port, tls,
                           lite_host_port, password_file)
    ordered_ids = [row["provider"] for row in verified["manifest"]["capsules"]]
    if ordered_ids != [row["provider"] for row in verified["bindings"]]:
        raise SessionError("DOE provider order mismatch")
    context["manifest_sha256"] = verified["manifest"]["manifest_sha256"]
    context["providers"] = {key: context["providers"][key] for key in ordered_ids}
    # The existing context does not convey native execution authority.
    return context


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared-plan", type=pathlib.Path, required=True)
    parser.add_argument("--litellm-control", type=pathlib.Path, required=True)
    parser.add_argument("--wow-control", type=pathlib.Path, required=True)
    args = parser.parse_args()
    try:
        verified = verify_pair(read_plan(args.prepared_plan), args.litellm_control, args.wow_control,
                               ROOT / "config/truenas-rdte-targets.json",
                               ROOT / "config/truenas-capsule-providers.json")
        print(json.dumps({"schema": "truenas-hot-pair-revalidation/v1",
                          "manifest_sha256": verified["manifest"]["manifest_sha256"],
                          "provider_count": len(verified["bindings"]),
                          "classification": "REVALIDATED_NOT_ADMITTED",
                          "runtime_executed": False, "native_launch_authorized": False}, sort_keys=True))
    except (SessionError, OSError, ValueError, KeyError, TypeError) as exc:
        print("prepared pair refused: " + type(exc).__name__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
