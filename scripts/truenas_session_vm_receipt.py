"""Non-actuating composition of a native VM provider receipt and trusted witnesses.

Not a registered provider, dispatcher or admission check. The future caller must
establish full census, artifact custody, and independent witness provenance.
This helper cannot authenticate assertions or authorize further mutation.
"""
from __future__ import annotations

from truenas_session_vm_inventory import VERSION, compare, valid_digest

BINDINGS = ("manifest_sha256", "artifact_sha256", "guest_identity_sha256",
            "boot_identity_sha256", "pool_identity_sha256", "attempt_sha256")
CENSUS_BINDINGS = tuple(k for k in BINDINGS if k not in {"artifact_sha256", "attempt_sha256"})
RECEIPT_ID = ("capsule_id", "provider", "provider_probe", "manifest_sha256",
              "artifact_sha256", "attempt_sha256")
FAILURES = frozenset({"ORACLE_FAILURE", "HARNESS_FAILURE", "ENVIRONMENT_FAILURE", "UNSUPPORTED"})


def reconcile(expected, receipt, baseline, before, after, witness):
    """Return minimized candidate receipt fields, not an actual runtime verdict.

    expected is the trusted external binding, not values copied from the provider.
    witness is supplied independently by the eventual trusted observer; a matching
    dictionary alone is not proof of provenance. The trusted caller must provide a
    fresh attempt identity and bind the actual artifact; a reused or copied
    digest does not prove execution. All observations share the same
    monotonic clock domain. No raw receipt or observation data is retained.
    """
    if (not isinstance(expected, dict) or expected.get("version") != VERSION
            or any(not valid_digest(expected.get(k)) for k in BINDINGS)
            or any(not isinstance(expected.get(k), str) or not expected[k] for k in RECEIPT_ID[:3])):
        raise ValueError("exact trusted VM binding required")
    result = {"verdict": "HARNESS_FAILURE", "provider_verdict": None,
              "authority_satisfied": False, "cleanup_satisfied": False,
              "platform_healthy": False, "resource_guardrail_satisfied": False,
              "effect_verified": False, "native_launch_authorized": False,
              "product_acceptance_inferred": False, "reason": "receipt-incomplete"}
    if (not isinstance(receipt, dict) or receipt.get("schema") != "truenas-capsule-execution/v1"
            or any(receipt.get(k) != expected[k] for k in RECEIPT_ID)
            or receipt.get("mutating") is not True or receipt.get("cleanup_required") is not True):
        result["reason"] = "receipt-binding-refused"
        return result
    provider_verdict = receipt.get("verdict")
    if isinstance(provider_verdict, str) and provider_verdict in FAILURES | {"SUPPORTED", "NOT_EXECUTED"}:
        result["provider_verdict"] = provider_verdict
    try:
        census = compare(baseline, before, after)
    except (ValueError, TypeError, KeyError):
        result["reason"] = "census-incomplete"
        return result
    bound = all(s.get(k) == expected[k] for s in (baseline, before, after) for k in CENSUS_BINDINGS)
    if not bound or not census["identity_satisfied"]:
        result["reason"] = "census-binding-refused"
        return result
    if (not isinstance(witness, dict) or witness.get("version") != VERSION
            or any(witness.get(k) != expected[k] for k in BINDINGS + RECEIPT_ID[:3])
            or type(witness.get("observed_monotonic_ns")) is not int
            or not before["captured_monotonic_ns"] < witness["observed_monotonic_ns"] <= after["captured_monotonic_ns"]):
        result["reason"] = "independent-witness-unbound"
        return result
    result["authority_satisfied"] = (receipt.get("authority_satisfied") is True
                                    and witness.get("authority_observed") is True)
    native = receipt.get("provider_receipt")
    terminal = (isinstance(native, dict) and type(receipt.get("executor_returncode")) is int
                and receipt["executor_returncode"] == 0 and receipt.get("timed_out", False) is False
                and type(receipt.get("provider_returncode")) is int
                and receipt["provider_returncode"] >= 0
                and native.get("reconcile_required") is False and "ambiguous_mutation" in native
                and native["ambiguous_mutation"] is None)
    if not terminal:
        result["reason"] = "terminal-outcome-unproven"
        return result
    # An empty VM inventory cannot establish the safety of retained storage.
    # Keep successful effect evidence separate from a proven safe final state.
    storage_safe = all(witness.get(k) is True for k in (
        "locked_after", "backing_bytes_unchanged", "retained_identity_observed"))
    result["cleanup_satisfied"] = (storage_safe and receipt.get("cleanup_satisfied") is True
                                  and native.get("native_cleanup") is True
                                  and census["inventory_residue_free"]
                                  and witness.get("retirement_observed") is True)
    result["platform_healthy"] = (receipt.get("platform_healthy") is True and census["pool_healthy"]
                                 and witness.get("platform_healthy") is True)
    result["resource_guardrail_satisfied"] = (receipt.get("resource_guardrail_satisfied") is True
                                             and witness.get("resource_guardrail_observed") is True)
    result["effect_verified"] = all(witness.get(k) is True for k in (
        "locked_before", "read_only_effect", "locked_after", "backing_bytes_unchanged", "retained_identity_observed"))
    gates = all(result[k] for k in ("authority_satisfied", "cleanup_satisfied", "platform_healthy",
                                    "resource_guardrail_satisfied"))
    if (provider_verdict == "SUPPORTED" and receipt["provider_returncode"] == 0
            and native.get("classification") == "SUPPORTED" and native.get("oracleSatisfied") is True):
        result["verdict"] = "SUPPORTED" if gates and result["effect_verified"] else "ORACLE_FAILURE"
        result["reason"] = "fixture-evidence-complete" if result["verdict"] == "SUPPORTED" else "independent-gate-held"
    elif (isinstance(provider_verdict, str) and provider_verdict in FAILURES
          and native.get("classification") == provider_verdict and native.get("oracleSatisfied") is False):
        result["verdict"] = provider_verdict
        result["reason"] = "provider-failure-preserved"
    else:
        # Contradictory terminal claims cannot establish safe continuation.
        result["cleanup_satisfied"] = False
        result["platform_healthy"] = False
        result["effect_verified"] = False
        result["reason"] = "provider-terminal-contradiction"
    return result
