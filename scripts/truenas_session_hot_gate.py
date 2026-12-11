#!/usr/bin/env python3
"""Mandatory before/after gate for the narrow hot-pair candidate.

No CLI or dispatch capability. The native harness must supply independently
bound observations and explicit resource floors after a fresh admission.
"""
from __future__ import annotations

import time

from truenas_session_hot_observer import compare
from truenas_session_hot_plan import SPECS
from truenas_session_manifest import SessionError
import truenas_session_runner as runner


# Finite public-safe failure provenance, not raw RPC messages or provider output.
DIAGNOSTIC_CODES = frozenset({
    "COMPLETE", "BINDING_REFUSED", "CAMPAIGN_RESERVE", "PRE_WITNESS_REFUSED",
    "CAPSULE_BUDGET", "PRE_OBSERVATION_UNAVAILABLE", "POST_OBSERVATION_UNAVAILABLE",
    "PROVIDER_COMPLETION_UNCERTAIN", "PROVIDER_VERDICT_NOT_SUPPORTED",
    "POST_WITNESS_REFUSED", "UPSTREAM_SESSION_STOP", "DEPENDENCY_NOT_SUPPORTED",
})


def valid_integer(value):
    return type(value) is int and value >= 0


def resource_witness(snapshot, floors):
    guest = snapshot.get("guest_memory")
    host = snapshot.get("host")
    observation = snapshot.get("observation")
    if not all(isinstance(x, dict) for x in (guest, host, observation)):
        return False
    if (host.get("schema") != "truenas-hot-effective-resource-sample/v1"
            or host.get("cgroup_hierarchy_observed") is not True
            or host.get("qemu_cgroup_placement_proven") is not True
            or host.get("native_guest_running_observed") is not True):
        return False
    if (guest.get("schema") != "truenas-hot-guest-memory-projection/v1"
            or guest.get("event_transport_identity_bound") is not True
            or guest.get("post_subscription_event_observed") is not True
            or guest.get("subscription_unsubscribe_acknowledged") is not True):
        return False
    for key in ("guest_identity_sha256", "boot_identity_sha256", "guest_installed_memory_bytes"):
        if guest.get(key) is None or guest[key] != observation.get(key):
            return False
    measurements = (
        (host.get("effective_available_memory_bytes"), floors["host_memory_bytes"]),
        (host.get("state_filesystem_free_bytes"), floors["host_storage_bytes"]),
        (guest.get("guest_available_memory_bytes"), floors["guest_memory_bytes"]),
    )
    return all(valid_integer(value) and value >= floor for value, floor in measurements)


class HotPairGate:
    def __init__(self, *, expected_manifest_sha256, baseline, capture, floors, deadline,
                 clock=time.monotonic, reserve_seconds=30):
        if (not isinstance(expected_manifest_sha256, str) or len(expected_manifest_sha256) != 64
                or any(c not in "0123456789abcdef" for c in expected_manifest_sha256)):
            raise SessionError("exact prepared manifest identity required")
        keys = {"host_memory_bytes", "host_storage_bytes", "guest_memory_bytes", "guest_storage_bytes"}
        if set(floors) != keys or any(not valid_integer(v) or v <= 0 for v in floors.values()):
            raise SessionError("positive explicit resource floors required")
        self.expected_manifest_sha256 = expected_manifest_sha256
        self.baseline = baseline
        self.capture = capture
        self.floors = dict(floors)
        self.deadline = deadline
        self.clock = clock
        if not valid_integer(reserve_seconds) or reserve_seconds < 30:
            raise SessionError("invalid post-observation and retirement reserve")
        self.reserve_seconds = reserve_seconds
        self.last_observed_ns = baseline['observation']['captured_monotonic_ns']
        self.consumed_capsules = set()

    def capture_next(self):
        if self.clock() >= self.deadline:
            raise SessionError('campaign deadline exhausted')
        snapshot = self.capture()
        tick = snapshot['observation']['captured_monotonic_ns']
        if not valid_integer(tick) or tick <= self.last_observed_ns or self.clock() >= self.deadline:
            raise SessionError('observation stale or outside campaign deadline')
        self.last_observed_ns = tick
        return snapshot

    def witness(self, before, after):
        comparison = compare(self.baseline["observation"], before["observation"],
                             after["observation"], min_storage_bytes=self.floors["guest_storage_bytes"])
        resources = all(resource_witness(snapshot, self.floors)
                        for snapshot in (before, after))
        comparison["resource_observations_satisfied"] = resources and comparison["storage_floor_satisfied"]
        comparison["sample_age_proven"] = False
        return comparison

    @staticmethod
    def clean(witness):
        return (witness["classification"] == "OBSERVATION_CLEAN_NOT_ADMITTED"
                and witness["resource_observations_satisfied"] is True)

    def refusal(self, capsule, provider, manifest_sha256, reason, code, witness=None):
        receipt = runner.not_executed_receipt(capsule, provider, manifest_sha256, reason)
        receipt.update({
            "authority_satisfied": bool(witness and witness["identity_satisfied"]),
            "cleanup_satisfied": bool(witness and witness["inventory_residue_free"]),
            "platform_healthy": bool(witness and witness["platform_healthy"]),
            "resource_guardrail_satisfied": bool(witness and witness["resource_observations_satisfied"]),
            "gate_pre": witness,
            "provider_verdict": None,
            "diagnostic_code": code,
        })
        return receipt

    def __call__(self, executor, capsule, provider, manifest_sha256, context, receipt_path):
        expected_id = capsule["provider"] + "-hot"
        if (manifest_sha256 != self.expected_manifest_sha256
                or capsule["provider"] not in SPECS or capsule["id"] != expected_id
                or provider.get("id") != capsule["provider"]
                or provider.get("probe") != SPECS[capsule["provider"]]["probe"]
                or capsule.get("namespace") != SPECS[capsule["provider"]]["app"]
                or expected_id in self.consumed_capsules):
            return self.refusal(capsule, provider, manifest_sha256, "exact hot-pair binding refused", "BINDING_REFUSED")
        try:
            if self.deadline - self.clock() <= self.reserve_seconds:
                return self.refusal(capsule, provider, manifest_sha256, "campaign time reserve exhausted", "CAMPAIGN_RESERVE")
            before = self.capture_next()
            pre = self.witness(self.baseline, before)
            if not self.clean(pre):
                return self.refusal(capsule, provider, manifest_sha256, "independent pre-observation refused", "PRE_WITNESS_REFUSED", pre)
            remaining = self.deadline - self.clock() - self.reserve_seconds
            estimate = capsule["resources"]["estimated_minutes"]
            if remaining <= 0 or not valid_integer(estimate) or estimate == 0:
                return self.refusal(capsule, provider, manifest_sha256, "capsule time budget exhausted", "CAPSULE_BUDGET")
            timeout = min(remaining, estimate * 60)
        except Exception as exc:
            return self.refusal(capsule, provider, manifest_sha256,
                                "pre-observation unavailable: " + type(exc).__name__, "PRE_OBSERVATION_UNAVAILABLE")

        self.consumed_capsules.add(expected_id)
        started = self.clock()
        try:
            receipt = runner.execute_capsule(executor, capsule, provider, manifest_sha256,
                                             context, receipt_path, timeout_seconds=timeout)
            runner.validate_capsule_receipt(receipt, capsule, provider, manifest_sha256)
        except Exception as exc:
            receipt = runner.harness_failure_receipt(capsule, provider, manifest_sha256,
                                                     "capsule execution uncertain: " + type(exc).__name__)
        receipt["capsule_elapsed_seconds"] = round(self.clock() - started, 3)
        provider_verdict = receipt["verdict"]
        receipt["provider_verdict"] = provider_verdict
        receipt["gate_pre"] = pre
        try:
            after = self.capture_next()
            post = self.witness(before, after)
        except Exception as exc:
            post = None
            receipt["gate_observation_error_type"] = type(exc).__name__
        receipt["gate_post"] = post
        # Both independent witnesses and provider-owned terminal cleanup must
        # agree. A clean inventory cannot reconcile an ambiguous async mutation.
        terminal = receipt.get("executor_returncode") == 0 and not receipt.get("timed_out")
        receipt["authority_satisfied"] = bool(receipt["authority_satisfied"] and post and post["identity_satisfied"])
        receipt["cleanup_satisfied"] = bool(terminal and receipt["cleanup_satisfied"] and post and post["inventory_residue_free"])
        receipt["platform_healthy"] = bool(terminal and receipt["platform_healthy"] and post and post["platform_healthy"])
        receipt["resource_guardrail_satisfied"] = bool(receipt["resource_guardrail_satisfied"] and post and post["resource_observations_satisfied"])
        if not terminal or post is None:
            receipt["verdict"] = "HARNESS_FAILURE"
        elif not all(receipt[key] for key in ("authority_satisfied", "cleanup_satisfied",
                                             "platform_healthy", "resource_guardrail_satisfied")):
            if provider_verdict == "SUPPORTED":
                receipt["verdict"] = "ORACLE_FAILURE"
        if not terminal:
            receipt["diagnostic_code"] = "PROVIDER_COMPLETION_UNCERTAIN"
        elif post is None:
            receipt["diagnostic_code"] = "POST_OBSERVATION_UNAVAILABLE"
        elif not all(receipt[key] for key in ("authority_satisfied", "cleanup_satisfied",
                                               "platform_healthy", "resource_guardrail_satisfied")):
            receipt["diagnostic_code"] = "POST_WITNESS_REFUSED"
        elif provider_verdict != "SUPPORTED":
            receipt["diagnostic_code"] = "PROVIDER_VERDICT_NOT_SUPPORTED"
        else:
            receipt["diagnostic_code"] = "COMPLETE"
        return receipt
