"""Read-only census for an already-owned, disposable native VM test guest.

This is an inventory witness, not a provider, admission gate or VM actuator.
The caller must supply a trusted, full-census transport for the exact guest.
No network client, credentials, raw RPC retention or lifecycle calls here.
"""
from __future__ import annotations

import hashlib
import json
import time

VERSION = "TrueNAS-25.10.7"
POOL = "rdtepool"
ROOT = "/mnt/rdtepool"
MAX_ROWS = 512
METHODS = frozenset({"system.version", "system.host_id", "system.info", "pool.query",
                     "vm.query", "vm.device.query", "pool.dataset.query", "filesystem.listdir"})


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def valid_digest(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def rows(value):
    if not isinstance(value, list) or len(value) >= MAX_ROWS or any(not isinstance(r, dict) for r in value):
        raise ValueError("missing, malformed or bounded inventory")
    return value


def names(value, key):
    result = [r.get(key) for r in rows(value)]
    if any(not isinstance(x, str) or not x or len(x) > 1024 for x in result) or len(set(result)) != len(result):
        raise ValueError("invalid or duplicate inventory identity")
    return sorted(result)


def capture(call, expected_guest_digest, manifest_digest, *, clock=time.monotonic_ns):
    """Project complete trusted query responses into minimized evidence.

    This first control requires zero VM definitions and devices at its clean
    boundaries. Positive counts are residue/contamination, not ownership.
    Caller must independently establish transport and observation provenance.
    """
    if not valid_digest(expected_guest_digest) or not valid_digest(manifest_digest):
        raise ValueError("exact guest and manifest identity required")

    def read(method, params):
        if method not in METHODS:
            raise ValueError("non-observation method refused")
        return call(method, params)

    def identity():
        version = read("system.version", [])
        host = read("system.host_id", [])
        info = read("system.info", [])
        if (version != VERSION or not isinstance(host, str) or not host or
                digest(host) != expected_guest_digest or not isinstance(info, dict) or
                info.get("boottime") is None):
            raise ValueError("guest or boot identity unavailable")
        return version, digest(host), digest(info["boottime"])

    first = identity()
    pools = rows(read("pool.query", [[]]))
    if len(pools) != 1 or pools[0].get("name") != POOL:
        raise ValueError("expected one disposable pool")
    pool = pools[0]
    guid = pool.get("guid")
    if type(guid) not in (int, str) or not str(guid).isdecimal() or int(guid) <= 0:
        raise ValueError("pool identity unavailable")
    vm_count = len(rows(read("vm.query", [[]])))
    device_count = len(rows(read("vm.device.query", [[]])))
    datasets = names(read("pool.dataset.query", [[], {"select": ["id"], "extra": {
        "flat": True, "properties": [], "retrieve_user_props": False,
        "exclude_internal_datasets": False}}]), "id")
    scoped = [x for x in datasets if x == POOL or x.startswith(POOL + "/")]
    if POOL not in scoped:
        raise ValueError("disposable root dataset not observed")
    entries = rows(read("filesystem.listdir", [ROOT, [], {"select": ["name", "type"]}]))
    root_names = names(entries, "name")
    if any("/" in n or n in {".", ".."} for n in root_names):
        raise ValueError("invalid root entry")
    if any(not isinstance(r.get("type"), str) or not r["type"] for r in entries):
        raise ValueError("root entry type unavailable")
    root_inventory = sorted((r["name"], r["type"]) for r in entries)
    if identity() != first:
        raise ValueError("guest or boot changed during observation")
    tick = clock()
    if type(tick) is not int or tick < 0:
        raise ValueError("invalid observation clock")
    return {"version": first[0], "guest_identity_sha256": first[1], "boot_identity_sha256": first[2],
            "manifest_sha256": manifest_digest, "pool_identity_sha256": digest(str(guid)),
            "captured_monotonic_ns": tick, "vm_count": vm_count, "vm_device_count": device_count,
            "pool_dataset_inventory_sha256": digest(scoped), "pool_root_inventory_sha256": digest(root_inventory),
            "pool_healthy": pool.get("status") == "ONLINE" and pool.get("healthy") is True,
            "raw_rpc_retained": False}


def compare(baseline, before, after):
    """Only a VM/dataset census verdict; no launch or product acceptance."""
    identity_keys = ("guest_identity_sha256", "boot_identity_sha256", "manifest_sha256", "pool_identity_sha256")
    inventory_keys = ("pool_dataset_inventory_sha256", "pool_root_inventory_sha256")
    samples = (baseline, before, after)
    for s in samples:
        if not isinstance(s, dict) or s.get("version") != VERSION:
            raise ValueError("exact native target required")
        if any(not valid_digest(s.get(k)) for k in identity_keys + inventory_keys):
            raise ValueError("incomplete identity or inventory witness")
        if any(type(s.get(k)) is not int or s[k] < 0 for k in ("captured_monotonic_ns", "vm_count", "vm_device_count")):
            raise ValueError("incomplete census or clock")
        if type(s.get("pool_healthy")) is not bool or s.get("raw_rpc_retained") is not False:
            raise ValueError("incomplete health or privacy witness")
    identity = (baseline["captured_monotonic_ns"] <= before["captured_monotonic_ns"] < after["captured_monotonic_ns"]
                and all(baseline[k] == before[k] == after[k] for k in identity_keys))
    residue = (all(s["vm_count"] == s["vm_device_count"] == 0 for s in samples)
               and all(baseline[k] == before[k] == after[k] for k in inventory_keys))
    healthy = all(s["pool_healthy"] for s in samples)
    classification = ("AUTHORITY_MISMATCH" if not identity else "SESSION_CONTAMINATED" if not residue
                      else "PLATFORM_UNHEALTHY" if not healthy else "VM_INVENTORY_CLEAN_NOT_ADMITTED")
    return {"classification": classification, "identity_satisfied": identity,
            "inventory_residue_free": residue, "pool_healthy": healthy, "platform_health_proven": False,
            "native_launch_authorized": False, "resource_guardrail_proven": False,
            "product_acceptance_inferred": False}
