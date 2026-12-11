"""Exact-target GARM partial census, for a separately trusted read-only transport.

Reuse the shared observer's bounded projection primitives. No transport client,
credentials, mutation, dispatch, admission, or executable manifest is provided.
TrueNAS 25.04.2.6 pool.dataset.query excludes internal datasets even when the
later exclude_internal_datasets option is supplied. core.get_jobs is credential
filtered. This module never claims complete cleanup, visibility attestation, or
memory/resource qualification.
"""
from __future__ import annotations

import re
import time
from truenas_session_hot_observer import digest, integer, text, obj, rows, unique_names
from truenas_session_manifest import SessionError

SCHEMA = "truenas-garm-scoped-census/v1"
VERSION = "25.04.2.6"
SYSTEM_VERSION = "TrueNAS-" + VERSION
PROVIDER = "garm-controller-f0f5-t6"
POOL = "rdtepool"
ROOT = "/mnt/rdtepool"
APP = "rdte-t6-garm"
DATASET = POOL + "/garm-t6"
FOUNDRY_REF = "6c75264ec6bf13bf42fc2b377fa990c28f7b7cfa"
METHODS = frozenset({
    "auth.me", "core.get_jobs", "system.version", "system.host_id",
    "system.info", "pool.query", "docker.config", "docker.status",
    "app.query", "pool.dataset.query", "filesystem.listdir", "filesystem.statfs",
})
IDENTITY_FIELDS = ("guest_identity_sha256", "boot_identity_sha256", "pool_identity_sha256")
INVENTORY_FIELDS = ("app_count", "app_inventory_sha256", "visible_dataset_count",
                    "visible_dataset_inventory_sha256", "root_entry_count",
                    "root_entry_inventory_sha256")
MAX_SAMPLE_NS = 60 * 10**9
ACTIVE_STATES = frozenset({"WAITING", "RUNNING"})


def sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def require(condition, code):
    if not condition:
        raise SessionError(code)


def validate_binding(binding):
    keys = {"session_id", "capsule_id", "manifest_sha256", "provider",
            "target_version", "foundry_commit", *IDENTITY_FIELDS}
    require(type(binding) is dict and set(binding) == keys, "BINDING_UNVERIFIED")
    require(binding["provider"] == PROVIDER and binding["target_version"] == VERSION
            and binding["foundry_commit"] == FOUNDRY_REF, "BINDING_UNVERIFIED")
    require(all(type(binding[k]) is str and re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,79}", binding[k])
                for k in ("session_id", "capsule_id")), "BINDING_UNVERIFIED")
    require(all(sha(binding[k]) for k in ("manifest_sha256", *IDENTITY_FIELDS)), "BINDING_UNVERIFIED")
    return digest(binding)


def read_role(read):
    me = obj(read("auth.me", []), "role readback")
    privilege = obj(me.get("privilege"), "privilege")
    roles = privilege.get("roles")
    require(type(roles) is list and 0 < len(roles) <= 512
            and all(type(r) is str and bool(r) for r in roles)
            and "FULL_ADMIN" in roles, "JOB_VISIBILITY_UNVERIFIED")
    # Keep the principal/roles only transiently to detect within-sample drift.
    return (integer(me.get("pw_uid"), "principal uid"),
            text(me.get("pw_name"), "principal name"), tuple(sorted(set(roles))))


def active_jobs(read):
    jobs = rows(read("core.get_jobs", [
        [["state", "in", ["WAITING", "RUNNING"]]],
        {"select": ["id", "state"], "extra": {"raw_result": False}},
    ]), "active jobs")
    ids = []
    for job in jobs:
        ids.append(integer(job.get("id"), "job id", 1))
        require(job.get("state") in ACTIVE_STATES, "JOB_CENSUS_UNVERIFIED")
    require(len(ids) == len(set(ids)), "JOB_CENSUS_UNVERIFIED")
    return len(ids)


def identity(read, binding):
    require(read("system.version", []) == SYSTEM_VERSION, "TARGET_MISMATCH")
    guest = digest(text(read("system.host_id", []), "guest identity"))
    info = obj(read("system.info", []), "system info")
    require(info.get("boottime") is not None, "BOOT_IDENTITY_UNVERIFIED")
    boot = digest(info["boottime"])
    physmem = integer(info.get("physmem"), "guest installed memory", 1)
    pools = rows(read("pool.query", [[]]), "pool")
    require(len(pools) == 1 and pools[0].get("name") == POOL, "POOL_IDENTITY_UNVERIFIED")
    pool = pools[0]
    guid = pool.get("guid")
    require(type(guid) in (str, int) and str(guid).isdecimal() and int(guid) > 0,
            "POOL_IDENTITY_UNVERIFIED")
    values = {"guest_identity_sha256": guest, "boot_identity_sha256": boot,
              "pool_identity_sha256": digest(str(guid))}
    require(all(values[k] == binding[k] for k in IDENTITY_FIELDS), "IDENTITY_MISMATCH")
    return values, physmem, pool.get("status") == "ONLINE" and pool.get("healthy") is True


def collect(call, binding, *, max_sample_ns, clock_ns=time.monotonic_ns):
    """Call must already be a bounded trusted observation transport; never open one.

    Explicit FULL_ADMIN readback is a visibility prerequisite, not a credential
    grant or independently authenticated claim. Two role/job/identity reads
    bracket the scoped inventory. Only minimized digests/counts leave this function.
    """
    binding_sha = validate_binding(binding)
    require(type(max_sample_ns) is int and 0 < max_sample_ns <= MAX_SAMPLE_NS,
            "SAMPLE_BUDGET_UNVERIFIED")

    def read(method, params):
        require(method in METHODS, "METHOD_REFUSED")
        return call(method, params)

    try:
        start = integer(clock_ns(), "sample start")
        first_role = read_role(read)
        first_identity, first_memory, first_health = identity(read, binding)
        before_jobs = active_jobs(read)
        docker = obj(read("docker.config", []), "docker config")
        state = obj(read("docker.status", []), "docker status")
        apps = rows(read("app.query", [[], {"select": ["id", "state"]}]), "application")
        app_ids = unique_names([text(r.get("id"), "application id") for r in apps], "application")
        # No claim that this older API can include internal runtime datasets.
        datasets = rows(read("pool.dataset.query", [[], {"select": ["id"], "extra": {
            "flat": True, "retrieve_children": False, "properties": [], "retrieve_user_props": False,
        }}]), "visible dataset")
        dataset_ids = unique_names([text(r.get("id"), "dataset id") for r in datasets], "dataset")
        visible = [v for v in dataset_ids if v == POOL or v.startswith(POOL + "/")]
        require(POOL in visible, "POOL_ROOT_UNVERIFIED")
        entries = rows(read("filesystem.listdir", [ROOT, [], {"select": ["name", "type"]}]), "root entry")
        names = unique_names([text(r.get("name"), "root name") for r in entries], "root entry")
        require(all("/" not in name and name not in {".", ".."} for name in names),
                "ROOT_ENTRY_UNVERIFIED")
        kinds = sorted((r["name"], text(r.get("type"), "entry type")) for r in entries)
        stat = obj(read("filesystem.statfs", [ROOT]), "storage stat")
        require(stat.get("fstype") == "zfs" and stat.get("dest") == ROOT
                and stat.get("source") == POOL, "MOUNT_IDENTITY_UNVERIFIED")
        storage = integer(stat.get("avail_blocks"), "available blocks") * integer(stat.get("blocksize"), "block size", 1)
        after_jobs = active_jobs(read)
        final_identity, final_memory, final_health = identity(read, binding)
        final_role = read_role(read)
        finish = integer(clock_ns(), "sample finish")
        require(first_role == final_role, "JOB_VISIBILITY_UNVERIFIED")
        require(first_identity == final_identity and first_memory == final_memory, "IDENTITY_MISMATCH")
        require(start < finish and finish - start <= max_sample_ns, "SAMPLE_TIME_UNVERIFIED")
        return {
            "schema": SCHEMA, "version": SYSTEM_VERSION, "binding_sha256": binding_sha,
            **first_identity, "started_monotonic_ns": start, "finished_monotonic_ns": finish,
            "guest_installed_memory_bytes": first_memory,
            "guest_available_storage_bytes": storage,
            "pool_health_observed": first_health and final_health,
            "apps_health_observed": docker.get("pool") == POOL and state.get("status") == "RUNNING",
            "app_count": len(app_ids), "app_inventory_sha256": digest(app_ids),
            "visible_dataset_count": len(visible), "visible_dataset_inventory_sha256": digest(visible),
            "root_entry_count": len(names), "root_entry_inventory_sha256": digest(kinds),
            "owned_app_absent": APP not in app_ids,
            "owned_dataset_absent": not any(v == DATASET or v.startswith(DATASET + "/") for v in visible),
            "owned_root_entry_absent": "garm-t6" not in names,
            "full_admin_role_reported": True, "role_continuity_reported": True,
            "active_job_counts": [before_jobs, after_jobs],
            "internal_datasets_observed": False, "port_ownership_observed": False,
            "guest_available_memory_observed": False, "source_custody_attested": False,
            "raw_rpc_retained": False,
        }
    except Exception:
        # Never retain native exception text, user details, or raw results.
        raise SessionError("GARM_CENSUS_UNVERIFIED") from None


def compare(binding, baseline, before, after, *, operation_started_ns, operation_finished_ns,
            max_sample_ns, max_gap_ns, min_storage_bytes):
    """Compare only independently supplied, same-boot scoped census packets.

    A clean result deliberately cannot satisfy the product's independent full
    membrane: internal runtime data, ports, memory, process ownership and source
    custody still require distinct trusted observations.
    """
    binding_sha = validate_binding(binding)
    require(type(max_sample_ns) is int and 0 < max_sample_ns <= MAX_SAMPLE_NS
            and type(max_gap_ns) is int and 0 < max_gap_ns <= MAX_SAMPLE_NS
            and type(min_storage_bytes) is int and min_storage_bytes > 0, "COMPARISON_BUDGET_UNVERIFIED")
    snaps = (baseline, before, after)
    for snap in snaps:
        require(type(snap) is dict and snap.get("schema") == SCHEMA and snap.get("version") == SYSTEM_VERSION
                and snap.get("binding_sha256") == binding_sha
                and all(snap.get(k) == binding[k] for k in IDENTITY_FIELDS), "CENSUS_IDENTITY_UNVERIFIED")
        for key in ("started_monotonic_ns", "finished_monotonic_ns", "guest_available_storage_bytes",
                    "guest_installed_memory_bytes", "app_count", "visible_dataset_count", "root_entry_count"):
            integer(snap.get(key), key)
        for key in ("app_inventory_sha256", "visible_dataset_inventory_sha256", "root_entry_inventory_sha256"):
            require(sha(snap.get(key)), "CENSUS_INVENTORY_UNVERIFIED")
        for key in ("pool_health_observed", "apps_health_observed", "owned_app_absent", "owned_dataset_absent",
                    "owned_root_entry_absent"):
            require(type(snap.get(key)) is bool, "CENSUS_WITNESS_UNVERIFIED")
        require(all(snap.get(k) is True for k in ("full_admin_role_reported", "role_continuity_reported")),
                "JOB_VISIBILITY_UNVERIFIED")
        require(all(snap.get(k) is False for k in ("internal_datasets_observed", "port_ownership_observed",
                    "guest_available_memory_observed", "source_custody_attested", "raw_rpc_retained")),
                "CENSUS_SCOPE_UNVERIFIED")
        jobs = snap.get("active_job_counts")
        require(type(jobs) is list and len(jobs) == 2 and all(type(n) is int and n >= 0 for n in jobs),
                "JOB_CENSUS_UNVERIFIED")
        require(0 < snap["finished_monotonic_ns"] - snap["started_monotonic_ns"] <= max_sample_ns,
                "SAMPLE_TIME_UNVERIFIED")
    start = integer(operation_started_ns, "operation start")
    finish = integer(operation_finished_ns, "operation finish")
    require(baseline["finished_monotonic_ns"] <= before["started_monotonic_ns"]
            and before["finished_monotonic_ns"] <= start < finish <= after["started_monotonic_ns"]
            and start - before["finished_monotonic_ns"] <= max_gap_ns
            and after["started_monotonic_ns"] - finish <= max_gap_ns, "CENSUS_CHRONOLOGY_UNVERIFIED")
    require(len({s["guest_installed_memory_bytes"] for s in snaps}) == 1, "GUEST_SHAPE_UNVERIFIED")
    clean = all(s["app_count"] == 0 and s["owned_app_absent"] and s["owned_dataset_absent"]
                and s["owned_root_entry_absent"] for s in snaps)
    clean = clean and all(baseline[k] == before[k] == after[k] for k in INVENTORY_FIELDS)
    jobs_clear = all(s["active_job_counts"] == [0, 0] for s in snaps)
    healthy = all(s["pool_health_observed"] and s["apps_health_observed"] for s in snaps)
    storage = all(s["guest_available_storage_bytes"] >= min_storage_bytes for s in snaps)
    classification = ("SCOPED_CENSUS_CONTAMINATED" if not clean else
                      "ACTIVE_JOBS_REPORTED" if not jobs_clear else
                      "SCOPED_HEALTH_UNVERIFIED" if not healthy else
                      "STORAGE_FLOOR_REFUSED" if not storage else "SCOPED_CENSUS_CLEAN_NOT_ADMITTED")
    return {
        "schema": "truenas-garm-scoped-comparison/v1", "classification": classification,
        "binding_sha256": binding_sha, "scoped_inventory_clean": clean,
        "no_inflight_jobs_reported": jobs_clear, "scoped_health_observed": healthy,
        "storage_floor_satisfied": storage,
        "zero_unintended_residue": False, "resource_guardrail_proven": False,
        "source_custody_attested": False, "native_launch_authorized": False,
        "product_acceptance_inferred": False,
        "scope": "visible app/dataset/root inventories and role-bracketed active-job readback only",
        "remaining": ["internal runtime residue", "host/guest port ownership", "available guest memory",
                      "effective host headroom", "trusted source custody", "owned process retirement"],
    }
