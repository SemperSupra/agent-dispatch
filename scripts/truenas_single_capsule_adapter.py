#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import pathlib
import stat
import sys
import tempfile

from truenas_session_manifest import SessionError, manifest_digest, validate_manifest

def load_json(path: pathlib.Path):
    value=json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value,dict):
        raise SessionError(f"{path}: top-level value must be an object")
    return value

def provider_map(path: pathlib.Path, *, snapshot=None):
    """Select the exact validated registry snapshot, never a later file read."""
    doc=load_json(path) if snapshot is None else snapshot
    if not isinstance(doc,dict) or doc.get("schema")!="truenas-capsule-providers/v1":
        raise SessionError("unsupported capsule provider registry schema")
    rows=doc.get("providers")
    if not isinstance(rows,list) or not rows:
        raise SessionError("provider registry requires providers")
    result={}
    for row in rows:
        if not isinstance(row,dict) or not isinstance(row.get("id"),str) or not row["id"]:
            raise SessionError("invalid capsule provider row")
        if row["id"] in result:
            raise SessionError("duplicate capsule provider")
        result[row["id"]]=row
    return result


def provider_snapshot(path: pathlib.Path):
    """Read one bounded, nonaliased registry file before lowering."""
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<before.st_size<=65536:
        raise SessionError("unsafe capsule provider registry file")
    raw=path.read_bytes()
    if len(raw)!=before.st_size:
        raise SessionError("provider registry changed while reading")
    try:
        snapshot=json.loads(raw)
    except (ValueError,UnicodeDecodeError) as exc:
        raise SessionError("invalid capsule provider registry JSON") from exc
    provider_map(path,snapshot=snapshot)
    return raw,(before.st_dev,before.st_ino),snapshot


def unchanged_registry(path: pathlib.Path, expected_raw: bytes, identity: tuple[int,int]):
    """Reject persistent registry replacement or bytes drift after validation."""
    after=path.lstat()
    if (not stat.S_ISREG(after.st_mode) or after.st_nlink!=1 or
            (after.st_dev,after.st_ino)!=identity or after.st_size!=len(expected_raw) or
            path.read_bytes()!=expected_raw):
        raise SessionError("provider registry changed after validation")

def lower_single(manifest_path, targets_path, providers_path):
    provider_raw,provider_identity,provider_doc=provider_snapshot(providers_path)
    # The validator and the final provider selection must use the SAME
    # bytes; checking the live path twice alone would permit an ABA swap.
    with tempfile.TemporaryDirectory(prefix="tn-provider-snapshot-") as directory:
        pinned=pathlib.Path(directory)/"providers.json"
        pinned.write_bytes(provider_raw)
        pinned.chmod(0o600)
        validated=validate_manifest(manifest_path,targets_path,pinned)
    manifest=load_json(manifest_path)
    if (manifest.get("manifest_sha256") != validated["manifest_sha256"]
            or manifest_digest(manifest) != validated["manifest_sha256"]):
        raise SessionError("session manifest changed after lowering validation")
    capsules=manifest["capsules"]
    if len(capsules)!=1:
        raise SessionError("single-capsule equivalence adapter requires exactly one capsule")
    capsule=capsules[0]
    provider=provider_map(providers_path,snapshot=provider_doc).get(capsule["provider"])
    if not provider:
        raise SessionError(f"unregistered provider: {capsule['provider']}")
    selector=provider.get("existing_selector")
    artifact=provider.get("control_artifact")
    probe=provider.get("probe")
    if not all(isinstance(x,str) and x for x in (selector,artifact,probe)):
        raise SessionError("provider lacks existing execution binding")
    unchanged_registry(providers_path,provider_raw,provider_identity)
    return {
        "schema":"truenas-single-capsule-lowering/v1",
        "session_id":validated["session_id"],
        "manifest_sha256":validated["manifest_sha256"],
        "version":validated["version"],
        "capsule_id":capsule["id"],
        "provider":capsule["provider"],
        "existing_selector":selector,
        "control_artifact":artifact,
        "probe":probe,
        "authority":capsule["authority"],
        "runtime_semantics_changed":False,
    }

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--manifest",type=pathlib.Path,required=True)
    p.add_argument("--targets",type=pathlib.Path,default=pathlib.Path("config/truenas-rdte-targets.json"))
    p.add_argument("--providers",type=pathlib.Path,default=pathlib.Path("config/truenas-capsule-providers.json"))
    a=p.parse_args()
    try:
        print(json.dumps(lower_single(a.manifest,a.targets,a.providers),indent=2,sort_keys=True))
        return 0
    except (SessionError,OSError,json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}",file=sys.stderr)
        return 2

if __name__=="__main__":
    raise SystemExit(main())
