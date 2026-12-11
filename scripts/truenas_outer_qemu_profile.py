#!/usr/bin/env python3
"""Resolve a finite outer-emulator profile; never install or launch an emulator.

The registry is reviewed source, not a workflow input. This first increment
admits only the existing stock baseline. CRE has an explicit reserved profile,
but no modified binary is admitted until its own qualification is established.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import stat
import sys

REGISTRY = pathlib.Path(__file__).resolve().parents[1] / "config/truenas-outer-qemu-profiles.json"
PATHS = {
    "stock": "/usr/bin/qemu-system-x86_64",
    "qemu-cre": "/opt/qemu-cre/bin/qemu-system-x86_64",
}


class ProfileError(RuntimeError):
    pass


def profile(profile_id, registry=REGISTRY):
    data = json.loads(registry.read_text(encoding="utf-8"))
    if data.get("schema") != "truenas-outer-qemu-profiles/v1" or data.get("default") != "stock":
        raise ProfileError("unexpected runtime profile registry")
    rows = data.get("profiles")
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ProfileError("invalid runtime profile inventory")
    ids = [row.get("id") for row in rows]
    if len(ids) != len(PATHS) or set(ids) != set(PATHS):
        raise ProfileError("unknown or duplicate runtime profile")
    if profile_id not in PATHS:
        raise ProfileError("unknown runtime profile")
    row = next(row for row in rows if row["id"] == profile_id)
    if row.get("executable") != PATHS[profile_id] or row.get("accelerator") != "kvm":
        raise ProfileError("runtime profile path or accelerator drift")
    if profile_id == "qemu-cre":
        # Deliberately no configurable executable path, digest override, or
        # download/install here. Qualification of the actual CRE runtime and
        # its integration must first earn a reviewed admission successor.
        raise ProfileError("QEMU CRE requested but exact qualified public runtime is not admitted; no fallback")
    if row.get("state") != "baseline" or row.get("source") != "runner-system-package":
        raise ProfileError("stock baseline profile not admitted")
    return row


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def trusted_file(path):
    # The outer harness runs its existing QEMU process under sudo.
    # Do not let a caller provide an executable or writable parent path.
    real = path.resolve(strict=True)
    for entry in (path, *path.parents, real, *real.parents):
        mode = entry.stat()
        if mode.st_uid != 0 or mode.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ProfileError("runtime path or ancestor is not root-owned and non-writable")
    if not real.is_file() or not real.stat().st_mode & stat.S_IXUSR:
        raise ProfileError("runtime is not a regular executable")
    return real


def resolve(profile_id):
    row = profile(profile_id)
    real = trusted_file(pathlib.Path(row["executable"]))
    return {
        "schema": "truenas-outer-qemu-selection/v1",
        "profile": profile_id,
        "executable": str(real),
        "executable_sha256": sha256_file(real),
        "accelerator_requested": row["accelerator"],
        "source": row["source"],
        "cre_instrumentation_qualified": False,
        "guest_execution_observed": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default="stock", choices=tuple(PATHS))
    parser.add_argument("--check-admission", action="store_true")
    args = parser.parse_args()
    try:
        if args.check_admission:
            profile(args.profile)
            print("PROFILE_ADMITTED_FOR_EXISTING_BASELINE")
        else:
            print(json.dumps(resolve(args.profile), sort_keys=True))
    except (OSError, ValueError, TypeError, ProfileError) as exc:
        print("runtime profile refused: " + str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
