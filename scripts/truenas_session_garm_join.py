"""Non-actuating cross-repository GARM evidence join.

The attempt and index must be supplied by a separate trusted custodian. Hashes
and chronology check consistency, not authenticity or freshness of that
custodian. A positive result is deliberately NOT a session success or admission.
No client, transport, executable context, credentials or registry mutation.
"""
import hashlib
import json
import math

import truenas_session_garm_census as census
import truenas_session_garm_memory as memory
from truenas_session_garm_preparation import (
    APPLIANCE, CONTROL, FOUNDRY_SUCCESSOR, PROBE_FILE, SOURCE_BLOBS,
)
from truenas_session_hot_observer import digest
from truenas_session_manifest import SessionError
from truenas_session_state import CapsuleOutcome

SCHEMA = "truenas-garm-attempt-index/v1"
MAX_BYTES = 65536
MAX_OPERATION_NS = 50 * 60 * 10**9
CENSUS_BLOB = "263e47f51b9cc8ee617cae08fe4e3fee58de15eb"
MEMORY_BLOB = "1ce1f216620259ad2c3da0e471cddcdda99310c6"
ROLES = {
    "product": SOURCE_BLOBS[PROBE_FILE],
    "baseline": CENSUS_BLOB, "before": CENSUS_BLOB, "after": CENSUS_BLOB,
    "memory_before": MEMORY_BLOB, "memory_after": MEMORY_BLOB,
}


def require(ok, code):
    if not ok:
        raise SessionError(code)


def uint(v):
    return type(v) is int and v >= 0


def attempt_digest(attempt):
    require(type(attempt) is dict and set(attempt) == {
        "schema", "attempt_id_sha256", "clock_domain_sha256", "binding",
        "control_archive_sha256", "product_source_commit", "operation_started_ns",
        "operation_finished_ns", "limits",
    }, "ATTEMPT_UNVERIFIED")
    require(attempt["schema"] == SCHEMA
            and all(census.sha(attempt[k]) and attempt[k] != "0"*64
                    for k in ("attempt_id_sha256", "clock_domain_sha256"))
            and attempt["control_archive_sha256"] == CONTROL["archive_sha256"]
            and attempt["product_source_commit"] == FOUNDRY_SUCCESSOR,
            "ATTEMPT_UNVERIFIED")
    census.validate_binding(attempt["binding"])
    start, finish = attempt["operation_started_ns"], attempt["operation_finished_ns"]
    require(uint(start) and uint(finish) and 0 < finish-start <= MAX_OPERATION_NS,
            "ATTEMPT_CHRONOLOGY_UNVERIFIED")
    limits = attempt["limits"]
    require(type(limits) is dict and set(limits) == {
        "max_sample_ns", "max_gap_ns", "max_delivery_ns", "min_storage_bytes",
        "min_guest_memory_bytes",
    } and all(type(v) is int and v > 0 for v in limits.values()), "LIMITS_UNVERIFIED")
    require(limits["max_sample_ns"] <= census.MAX_SAMPLE_NS
            and limits["max_gap_ns"] <= census.MAX_SAMPLE_NS
            and limits["max_delivery_ns"] <= memory.MAX_DELIVERY_NS, "LIMITS_UNVERIFIED")
    return digest(attempt)


def strict_object(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, "PAYLOAD_SIZE_UNVERIFIED")

    def unique(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError("duplicate")
            obj[k] = v
        return obj

    def finite(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError("nonfinite")
        return number

    def reject_constant(_):
        raise ValueError("nonfinite")

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                           parse_float=finite, parse_constant=reject_constant)
    except (ValueError, UnicodeError, RecursionError):
        raise SessionError("PAYLOAD_JSON_UNVERIFIED") from None
    require(type(value) is dict, "PAYLOAD_JSON_UNVERIFIED")
    return value


def check_index(attempt, index, payloads):
    subject = attempt_digest(attempt)
    require(type(index) is dict and set(index) == set(ROLES)
            and type(payloads) is dict and set(payloads) == set(ROLES), "ROLE_INVENTORY_UNVERIFIED")
    values = {}
    seen = set()
    for role, producer in ROLES.items():
        row, raw = index[role], payloads[role]
        require(type(row) is dict and set(row) == {
            "role", "attempt_sha256", "producer_git_blob", "payload_sha256",
            "started_monotonic_ns", "finished_monotonic_ns",
        } and row["role"] == role and row["attempt_sha256"] == subject
                and row["producer_git_blob"] == producer, "CAPTURE_IDENTITY_UNVERIFIED")
        start, finish = row["started_monotonic_ns"], row["finished_monotonic_ns"]
        require(uint(start) and uint(finish) and start < finish, "CAPTURE_CHRONOLOGY_UNVERIFIED")
        require(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES
                and census.sha(row["payload_sha256"])
                and hashlib.sha256(raw).hexdigest() == row["payload_sha256"],
                "CAPTURE_BYTES_UNVERIFIED")
        require(row["payload_sha256"] not in seen, "DUPLICATE_CAPTURE")
        seen.add(row["payload_sha256"])
        values[role] = strict_object(raw)
    return subject, values


def product_binding(binding):
    return {
        "session_id": binding["session_id"], "capsule_id": binding["capsule_id"],
        "foundry_commit": binding["foundry_commit"], "manifest_sha256": binding["manifest_sha256"],
        "target_version": binding["target_version"],
        "appliance": "ghcr.io/sempersupra/garm-appliance@" + APPLIANCE,
        "app_name": census.APP, "dataset": census.DATASET, "guest_service_port": 30880,
        "control_file_sha256": CONTROL["control_sha256"],
    }


def interval(row):
    return (row["started_monotonic_ns"], row["finished_monotonic_ns"])


def check_memory(binding, packet, row, installed, limit):
    require(packet.get("schema") == "truenas-garm-memory-projection/v1"
            and packet.get("classification") == "METRIC_PROJECTED_NOT_ADMITTED"
            and packet.get("binding_sha256") == census.validate_binding(binding)
            and packet.get("version") == census.SYSTEM_VERSION
            and all(packet.get(k) == binding[k] for k in (
                "guest_identity_sha256", "boot_identity_sha256")),
            "MEMORY_IDENTITY_UNVERIFIED")
    require(all(packet.get(k) is False for k in ("source_sample_age_proven",
            "continuous_peak_observed", "source_custody_attested",
            "resource_admission_inferred", "native_launch_authorized")), "MEMORY_SCOPE_UNVERIFIED")
    total, available = packet.get("guest_installed_memory_bytes"), packet.get("guest_available_memory_bytes")
    require(type(total) is int and total == installed and type(available) is int
            and 0 < available <= total, "MEMORY_VALUE_UNVERIFIED")
    ack, delivered, end = (packet.get(k) for k in ("acknowledged_monotonic_ns",
        "delivered_monotonic_ns", "finished_monotonic_ns"))
    require(all(uint(n) for n in (ack, delivered, end))
            and (ack, end) == interval(row) and ack < delivered <= end
            and end-ack <= limit["max_delivery_ns"]
            and type(packet.get("delivery_delay_ns")) is int
            and packet["delivery_delay_ns"] == delivered-ack, "MEMORY_CHRONOLOGY_UNVERIFIED")
    return available >= limit["min_guest_memory_bytes"]


def evaluate(attempt, index, payloads, *, product_gate):
    """Use reviewed pure product_gate with independent=None, never fake a full witness.

    This accepts only capture metadata supplied out of band. It cannot verify
    that the custodian actually observed the execution or control its own clock.
    No successful branch sets any generic session-acceptance flag.
    """
    subject, values = check_index(attempt, index, payloads)
    b = attempt["binding"]
    start, finish = attempt["operation_started_ns"], attempt["operation_finished_ns"]
    lim = attempt["limits"]
    require(interval(index["product"]) == (start, finish), "PRODUCT_CHRONOLOGY_UNVERIFIED")
    for role in ("baseline", "before", "after"):
        packet = values[role]
        require(interval(index[role]) == (packet.get("started_monotonic_ns"),
                                          packet.get("finished_monotonic_ns")),
                "CENSUS_CHRONOLOGY_UNVERIFIED")
    # The producer's pure gate checks all product F0-F5 fields and own cleanup.
    # It must explicitly request the still-missing independent membrane.
    require(product_gate(values["product"], None, product_binding(b)) ==
            "INDEPENDENT_MEMBRANE_REQUIRED", "PRODUCT_UNVERIFIED")
    scoped = census.compare(b, values["baseline"], values["before"], values["after"],
        operation_started_ns=start, operation_finished_ns=finish,
        max_sample_ns=lim["max_sample_ns"], max_gap_ns=lim["max_gap_ns"],
        min_storage_bytes=lim["min_storage_bytes"])
    require(scoped["classification"] == "SCOPED_CENSUS_CLEAN_NOT_ADMITTED",
            "SCOPED_CENSUS_REFUSED")
    installed = values["before"]["guest_installed_memory_bytes"]
    before, after = interval(index["memory_before"]), interval(index["memory_after"])
    require(index["baseline"]["finished_monotonic_ns"] <= before[0] < before[1] <= start
            and finish <= after[0] < after[1]
            and start-before[1] <= lim["max_gap_ns"] and after[0]-finish <= lim["max_gap_ns"],
            "MEMORY_PHASE_UNVERIFIED")
    # Do not short-circuit validation of the second packet if the first is low.
    memory_ok = [check_memory(b, values[role], index[role], installed, lim)
                 for role in ("memory_before", "memory_after")]
    require(all(memory_ok), "REPORTED_MEMORY_FLOOR_REFUSED")
    return {
        "schema": "truenas-garm-partial-evidence-join/v1",
        "classification": "PARTIAL_EVIDENCE_CONSISTENT_NOT_ADMITTED",
        "attempt_sha256": subject, "binding_sha256": census.validate_binding(b),
        "product_phase_consistent": True, "scoped_census_consistent": True,
        "delivered_memory_floor_consistent": True,
        "source_custody_attested": False, "source_sample_age_proven": False,
        "full_cleanup_proven": False, "resource_guardrail_proven": False,
        "native_execution_proven": False, "native_launch_authorized": False,
        "release_authority": False,
    }


def held_outcome(capsule_id):
    """Use the existing session-state type, but never emit a runnable receipt."""
    return CapsuleOutcome(capsule_id=capsule_id, verdict="NOT_EXECUTED", mutating=True,
                          cleanup_required=True, cleanup_satisfied=False,
                          platform_healthy=False, authority_satisfied=False,
                          resource_guardrail_satisfied=False)
