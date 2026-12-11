#!/usr/bin/env python3
"""Read-only observation for the isolated TrueNAS hot-pair experiment.

No dispatch, lifecycle mutation, resource admission, or remote host support.
Only the exact historical guest profile and synthetic rdtepool are supported.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import time
from typing import Any, Callable

from truenas_middleware_ddp_probe import WebSocket, ddp_call, wait_for
from truenas_session_hot_plan import SPECS, VERSION
from truenas_session_manifest import SessionError

SCHEMA = "truenas-hot-guest-observation/v1"
POOL = "rdtepool"
ROOT = "/mnt/rdtepool"
MAX_ROWS = 512
OWNED_DATASETS = frozenset(spec["dataset"] for spec in SPECS.values())
OWNED_DIRS = frozenset(name.split("/", 1)[1] for name in OWNED_DATASETS)
METHODS = frozenset({
    "system.version", "system.host_id", "system.info", "pool.query",
    "docker.config", "docker.status", "app.query", "pool.dataset.query",
    "filesystem.listdir", "filesystem.statfs",
})


def digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def integer(value, label, minimum=0):
    if type(value) is not int or value < minimum:
        raise SessionError(f"invalid {label}")
    return value


def text(value, label):
    if not isinstance(value, str) or not value or len(value) > 1024:
        raise SessionError(f"invalid {label}")
    return value


def obj(value, label):
    if not isinstance(value, dict):
        raise SessionError(f"invalid {label}")
    return value


def rows(value, label):
    if not isinstance(value, list) or len(value) > MAX_ROWS:
        raise SessionError(f"invalid {label} inventory")
    return [obj(row, label) for row in value]


def unique_names(values, label):
    if len(values) != len(set(values)):
        raise SessionError(f"duplicate {label} identities")
    return sorted(values)


def collect(call: Callable, expected_host_digest: str) -> dict:
    """Collect minimized evidence; call is a trusted, read-only transport."""
    def read(method, params):
        if method not in METHODS:
            raise SessionError("non-observation method refused")
        return call(method, params)

    version = read("system.version", [])
    if version != "TrueNAS-" + VERSION:
        raise SessionError("guest version mismatch")
    host_digest = digest(text(read("system.host_id", []), "guest host identity"))
    if host_digest != expected_host_digest:
        raise SessionError("disposable guest identity mismatch")

    info = obj(read("system.info", []), "system info")
    if info.get("boottime") is None:
        raise SessionError("guest boot identity missing")
    boot_digest = digest(info["boottime"])
    physmem = integer(info.get("physmem"), "guest installed memory", 1)

    pools = rows(read("pool.query", [[]]), "pool")
    if len(pools) != 1 or pools[0].get("name") != POOL:
        raise SessionError("expected exactly one disposable data pool")
    pool = pools[0]
    guid = pool.get("guid")
    if type(guid) is not int and not isinstance(guid, str):
        raise SessionError("pool identity missing")
    if not str(guid).isdecimal() or int(guid) <= 0:
        raise SessionError("pool identity invalid")
    docker = obj(read("docker.config", []), "docker config")
    docker_state = obj(read("docker.status", []), "docker status")

    apps = rows(read("app.query", [[], {"select": ["id", "state"]}]), "application")
    app_ids = unique_names([text(r.get("id"), "application id") for r in apps], "application")
    datasets = rows(read("pool.dataset.query", [[], {"select": ["id"], "extra": {
        "flat": True, "properties": [], "retrieve_user_props": False,
        "exclude_internal_datasets": False,
    }}]), "dataset")
    all_ids = unique_names([text(r.get("id"), "dataset id") for r in datasets], "dataset")
    pool_ids = [name for name in all_ids if name == POOL or name.startswith(POOL + "/")]
    if POOL not in pool_ids:
        raise SessionError("disposable root dataset not observed")
    entries = rows(read("filesystem.listdir", [ROOT, [], {"select": ["name", "type"]}]), "directory")
    names = unique_names([text(r.get("name"), "directory entry") for r in entries], "directory")
    if any("/" in name or name in {".", ".."} for name in names):
        raise SessionError("unexpected directory entry")
    stat = obj(read("filesystem.statfs", [ROOT]), "storage stat")
    if stat.get("fstype") != "zfs" or stat.get("dest") != ROOT:
        raise SessionError("disposable pool mount identity mismatch")
    storage = integer(stat.get("avail_blocks"), "available blocks") * integer(stat.get("blocksize"), "block size", 1)

    # Keep only scoped digests, counts, and Boolean witnesses. No raw RPC,
    # credentials, application configuration, serials, or host identifiers.
    return {
        "schema": SCHEMA, "version": version,
        "guest_identity_sha256": host_digest, "boot_identity_sha256": boot_digest,
        "pool_identity_sha256": digest(str(guid)),
        "captured_monotonic_ns": time.monotonic_ns(),
        "pool_healthy": pool.get("status") == "ONLINE" and pool.get("healthy") is True,
        "apps_healthy": docker.get("pool") == POOL and docker_state.get("status") == "RUNNING",
        "app_count": len(app_ids), "app_inventory_sha256": digest(app_ids),
        "pool_dataset_count": len(pool_ids), "pool_dataset_inventory_sha256": digest(pool_ids),
        "pool_root_entry_count": len(names), "pool_root_inventory_sha256": digest(names),
        "owned_dataset_absent": not any(
            name == owned or name.startswith(owned + "/")
            for name in pool_ids for owned in OWNED_DATASETS
        ),
        "owned_root_entry_absent": OWNED_DIRS.isdisjoint(names),
        "guest_installed_memory_bytes": physmem,
        "guest_available_storage_bytes": storage,
        "guest_available_memory_observed": False,
        "raw_rpc_retained": False,
    }


def observe_guest(port: int, tls: bool, password_file: pathlib.Path, expected_host_digest: str) -> dict:
    """Bounded loopback observer for a guest already created by the owner harness.

    The caller must bind expected_host_digest from that exact disposable boot.
    This is not a general-purpose TrueNAS client or a live-site readiness claim.
    """
    if type(port) is not int or not 1 <= port <= 65535 or type(tls) is not bool:
        raise SessionError("invalid loopback binding")
    if len(expected_host_digest) != 64 or any(c not in "0123456789abcdef" for c in expected_host_digest):
        raise SessionError("expected disposable guest digest required")
    if password_file.is_symlink() or not password_file.is_file() or password_file.stat().st_size > 1024:
        raise SessionError("invalid disposable credential file")
    ws = None
    try:
        password = password_file.read_text(encoding="utf-8").strip()
        if not password:
            raise SessionError("missing disposable credential")
        ws = WebSocket("127.0.0.1", port, timeout=8, tls=tls)
        ws.send_json({"msg": "connect", "version": "1", "support": ["1"]})
        if wait_for(ws, lambda m: m.get("msg") in {"connected", "failed"}).get("msg") != "connected":
            raise SessionError("observer connection refused")
        auth = ddp_call(ws, "1", "auth.login_ex", [{
            "mechanism": "PASSWORD_PLAIN", "username": "truenas_admin", "password": password,
        }])
        if not isinstance(auth, dict) or auth.get("response_type") != "SUCCESS":
            raise SessionError("observer authentication refused")
        request_id = 1

        def call(method, params):
            nonlocal request_id
            if method not in METHODS:
                raise SessionError("method refused")
            request_id += 1
            return ddp_call(ws, str(request_id), method, params)

        return collect(call, expected_host_digest)
    except Exception as exc:
        # Never retain server error bodies or authentication material.
        raise SessionError("guest observation failed: " + type(exc).__name__) from None
    finally:
        if ws is not None:
            ws.close()


IDENTITY_KEYS = ("version", "guest_identity_sha256", "boot_identity_sha256", "pool_identity_sha256")
INVENTORY_KEYS = (
    "app_count", "app_inventory_sha256", "pool_dataset_count",
    "pool_dataset_inventory_sha256", "pool_root_entry_count", "pool_root_inventory_sha256",
)


def compare(baseline: dict, before: dict, after: dict, *, min_storage_bytes: int) -> dict:
    """Compare one capsule against the initial clean baseline.

    This is an inventory/health/storage witness, not a byte-level or complete
    resource witness. A separate admission gate must verify live memory,
    host headroom, bounded execution, and the product-specific oracle.
    """
    integer(min_storage_bytes, "storage floor", 1)
    for snap in (baseline, before, after):
        if snap.get("schema") != SCHEMA or snap.get("version") != "TrueNAS-" + VERSION:
            raise SessionError("unexpected observation schema or version")
        for key in ("pool_healthy", "apps_healthy", "owned_dataset_absent", "owned_root_entry_absent"):
            if type(snap.get(key)) is not bool:
                raise SessionError("incomplete Boolean witness")
        for key in ("app_count", "pool_dataset_count", "pool_root_entry_count",
                    "captured_monotonic_ns", "guest_available_storage_bytes", "guest_installed_memory_bytes"):
            integer(snap.get(key), key)
        for key in (*IDENTITY_KEYS[1:], "app_inventory_sha256",
                    "pool_dataset_inventory_sha256", "pool_root_inventory_sha256"):
            value = snap.get(key)
            if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                raise SessionError("incomplete identity witness")

    fresh = baseline["captured_monotonic_ns"] <= before["captured_monotonic_ns"] < after["captured_monotonic_ns"]
    identity = fresh and all(
        baseline[key] == before[key] == after[key] for key in IDENTITY_KEYS
    )
    healthy = all(s["pool_healthy"] and s["apps_healthy"] for s in (baseline, before, after))
    residue = all(
        s["app_count"] == 0 and s["owned_dataset_absent"] and s["owned_root_entry_absent"]
        for s in (baseline, before, after)
    ) and all(baseline[key] == before[key] == after[key] for key in INVENTORY_KEYS)
    storage = all(s["guest_available_storage_bytes"] >= min_storage_bytes for s in (baseline, before, after))

    if not identity:
        classification = "AUTHORITY_MISMATCH"
    elif not residue:
        classification = "SESSION_CONTAMINATED"
    elif not healthy:
        classification = "PLATFORM_UNHEALTHY"
    elif not storage:
        classification = "RESOURCE_GUARDRAIL"
    else:
        classification = "OBSERVATION_CLEAN_NOT_ADMITTED"

    return {
        "schema": "truenas-hot-observation-comparison/v1",
        "classification": classification,
        "identity_satisfied": identity, "inventory_residue_free": residue,
        "platform_healthy": healthy, "storage_floor_satisfied": storage,
        "resource_guardrail_proven": False, "native_launch_authorized": False,
        "product_acceptance_inferred": False,
        "scope": "apps, pool dataset identities, immediate pool root entries, pool/docker health, available storage",
        "limitations": ["no guest available-memory witness", "no host headroom witness",
                        "no file-content, snapshot, or internal runtime-cache parity claim"],
    }
