#!/usr/bin/env python3
"""Bounded, credential-free reduction of a duplicate-field regression witness.

The reducer removes optional JSON field-pair occurrences.  The eight required
manifest fields remain fixed, so an empty reduction candidate is a legitimate
accepted manifest rather than a syntax error.  One-minimality is explicitly
checked in this domain; no claim of global byte or token minimality is made.

Only the supplied modules execute the production contract.  This file does not
implement another validator or manufacture a production mutant.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import random
import sys
import time
from typing import Any, Callable, Sequence, TypeVar


PASS = "PASS"
FAIL = "FAIL"
INCONCLUSIVE = "INCONCLUSIVE"
VERDICTS = frozenset((PASS, FAIL, INCONCLUSIVE))
PINNED_SOURCE_SHA = "4ca40e735b522212fa3a5fda4df2ded66683719f"
ADDED_DUPLICATE_COUNT = 16
MAX_ORACLE_CALLS = 128
T = TypeVar("T")


def ddmin(
    elements: Sequence[T],
    oracle: Callable[[Sequence[T]], str],
    *,
    max_calls: int = MAX_ORACLE_CALLS,
) -> dict[str, Any]:
    """Reduce a FAIL-inducing sequence and independently check one-minimality.

    Only the literal FAIL verdict permits a reduction.  PASS and INCONCLUSIVE
    never do.  An oracle exception or an unrecognized verdict is inconclusive.
    A hard call budget bounds even a nonmonotone or unreliable oracle.

    The returned reduced_input uses the caller's element objects.  The
    one_minimal field is True only when the final candidate repeats FAIL and
    every single-element deletion explicitly yields PASS.  Inconclusive
    deletions cannot support that claim.
    """
    if type(max_calls) is not int or max_calls < 1:
        raise ValueError("max_calls must be a positive integer")

    current = list(elements)
    calls = 0
    exceptions: list[str] = []

    class BudgetExhausted(Exception):
        pass

    def evaluate(candidate: Sequence[T]) -> str:
        nonlocal calls
        if calls >= max_calls:
            raise BudgetExhausted
        calls += 1
        try:
            verdict = oracle(list(candidate))
        except Exception as exc:
            exceptions.append(type(exc).__name__)
            return INCONCLUSIVE
        if not isinstance(verdict, str) or verdict not in VERDICTS:
            return INCONCLUSIVE
        return verdict

    result: dict[str, Any] = {
        "status": "UNSTARTED",
        "reduced_input": current,
        "original_verdict": None,
        "final_verdict": None,
        "one_minimal": None,
        "single_deletion_verdicts": [],
        "oracle_calls": 0,
        "max_oracle_calls": max_calls,
        "oracle_exception_types": exceptions,
    }
    try:
        result["original_verdict"] = evaluate(current)
        if result["original_verdict"] != FAIL:
            result["status"] = "ORIGINAL_NOT_REPRODUCED"
            return result

        partitions = min(2, len(current))
        while current:
            width = (len(current) + partitions - 1) // partitions
            accepted_reduction = False
            for start in range(0, len(current), width):
                candidate = current[:start] + current[start + width :]
                if evaluate(candidate) == FAIL:
                    current = candidate
                    partitions = min(max(2, partitions - 1), len(current))
                    accepted_reduction = True
                    break
            if accepted_reduction:
                continue
            if partitions >= len(current):
                break
            partitions = min(len(current), partitions * 2)

        # A fresh call, rather than a cached search result, establishes that
        # the retained input still satisfies the original failure predicate.
        result["final_verdict"] = evaluate(current)
        if result["final_verdict"] != FAIL:
            result["status"] = "REPRODUCTION_LOST"
            return result

        deletion_results = result["single_deletion_verdicts"]
        for index in range(len(current)):
            verdict = evaluate(current[:index] + current[index + 1 :])
            deletion_results.append({"removed_index": index, "verdict": verdict})

        if any(item["verdict"] == FAIL for item in deletion_results):
            result["status"] = "NOT_ONE_MINIMAL"
            result["one_minimal"] = False
        elif any(item["verdict"] == INCONCLUSIVE for item in deletion_results):
            result["status"] = "MINIMALITY_INCONCLUSIVE"
        else:
            result["status"] = "ONE_MINIMAL_VERIFIED"
            result["one_minimal"] = True
        return result
    except BudgetExhausted:
        result["status"] = "BUDGET_EXHAUSTED"
        return result
    finally:
        result["reduced_input"] = current
        result["oracle_calls"] = calls


def _invoke(module: Any, raw: bytes, payload: bytes) -> dict[str, Any]:
    """Observe an actual supplied contract module; unexpected errors abstain."""
    try:
        receipt = module.verify(
            raw,
            trusted_source_sha=PINNED_SOURCE_SHA,
            observed_revision="rev-ddmin",
            payload=payload,
        )
    except Exception as exc:
        denied_type = getattr(module, "Denied", None)
        if isinstance(denied_type, type) and isinstance(exc, denied_type):
            return {"status": "DENY", "reason": str(exc)}
        return {"status": INCONCLUSIVE, "exception_type": type(exc).__name__}

    # A missing or malformed receipt is not accepted evidence.  These are
    # receipt checks for this fixed fixture, not a second manifest validator.
    expected = {
        "schema": "artifact-packet-receipt/v1",
        "source_sha": PINNED_SOURCE_SHA,
        "artifact_id": "ddmin-public-fixture",
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
        "size_bytes": len(payload),
        "revision_match": True,
        "fixture_verified": True,
        "provider_access_verified": False,
        "max_cost_usd": 0,
        "data_class": "public-synthetic",
    }
    if type(receipt) is not dict or receipt != expected:
        return {"status": INCONCLUSIVE, "reason": "UNEXPECTED_RECEIPT"}
    return {"status": "ACCEPT", "receipt": receipt}


def _classify(original: dict[str, Any], mutant: dict[str, Any]) -> str:
    if original["status"] == INCONCLUSIVE or mutant["status"] == INCONCLUSIVE:
        return INCONCLUSIVE
    if original == {"status": "DENY", "reason": "DUPLICATE_FIELD"}:
        if mutant["status"] == "ACCEPT":
            return FAIL
        if mutant == original:
            return PASS
        return INCONCLUSIVE
    if original["status"] == mutant["status"] == "ACCEPT":
        return PASS
    # Invalid syntax, bounds failures, or another regression are outside the
    # duplicate-check failure predicate.  Do not count them as a discovery.
    return INCONCLUSIVE


def run_reduction(original_module: Any, mutant_module: Any, seed: int) -> dict[str, Any]:
    """Build and reduce a real JSON witness against independently supplied modules."""
    if type(seed) is not int:
        raise ValueError("seed must be an integer")
    started = time.perf_counter()
    rng = random.Random(seed)
    payload = b"Public synthetic payload for duplicate-field reduction.\n"
    base_pairs = [
        ("schema", "artifact-packet/v1"),
        ("artifact_id", "ddmin-public-fixture"),
        ("source_sha", PINNED_SOURCE_SHA),
        ("data_class", "public-synthetic"),
        ("locator", "fixture://method-trials/reduction-case"),
        ("revision", "rev-ddmin"),
        ("sha256", hashlib.sha256(payload).hexdigest()),
        ("size_bytes", len(payload)),
    ]
    additions = [
        {"occurrence_id": index, "key": key, "value": value}
        for index, (key, value) in enumerate(
            rng.choices(base_pairs, k=ADDED_DUPLICATE_COUNT)
        )
    ]
    layout = [("base", index) for index in range(len(base_pairs))]
    layout += [("addition", index) for index in range(len(additions))]
    rng.shuffle(layout)

    def render(candidate: Sequence[dict[str, Any]]) -> bytes:
        by_id = {item["occurrence_id"]: item for item in candidate}
        fragments = []
        for kind, index in layout:
            if kind == "base":
                key, value = base_pairs[index]
            else:
                if index not in by_id:
                    continue
                key, value = by_id[index]["key"], by_id[index]["value"]
            fragments.append(
                json.dumps(key, ensure_ascii=True)
                + ": "
                + json.dumps(value, ensure_ascii=True, allow_nan=False)
            )
        return ("{\n  " + ",\n  ".join(fragments) + "\n}\n").encode("utf-8")

    oracle_calls = 0
    observations: list[dict[str, Any]] = []

    def observe(candidate: Sequence[dict[str, Any]]) -> dict[str, Any]:
        nonlocal oracle_calls
        if oracle_calls >= MAX_ORACLE_CALLS:
            raise RuntimeError("reduction oracle call budget exceeded")
        oracle_calls += 1
        raw = render(candidate)
        # json.loads here checks syntactic validity of our generated fixture.
        # Duplicate rejection remains exclusively the production oracle's job.
        try:
            decoded = json.loads(raw)
            syntax_valid = type(decoded) is dict
        except (UnicodeDecodeError, json.JSONDecodeError):
            syntax_valid = False
        original = _invoke(original_module, raw, payload)
        mutant = _invoke(mutant_module, raw, payload)
        verdict = _classify(original, mutant) if syntax_valid else INCONCLUSIVE
        observation = {
            "verdict": verdict,
            "json_syntax_valid": syntax_valid,
            "original": original,
            "mutant": mutant,
            "added_duplicate_count": len(candidate),
            "manifest_bytes": len(raw),
        }
        observations.append(observation)
        return observation

    control = observe([])
    original_observation = observe(additions)
    report: dict[str, Any] = {
        "experiment": "duplicate_field_delta_debugging",
        "seed": seed,
        "pinned_source_sha": PINNED_SOURCE_SHA,
        "failure_predicate": "original DENY DUPLICATE_FIELD and mutant verified ACCEPT",
        "reduction_domain": "Optional duplicate field-pair occurrences; eight required base fields remain fixed",
        "minimality_scope": "One-minimal in the optional-occurrence domain; not global byte or token minimality",
        "control": control,
        "original_observation": original_observation,
        "original_duplicate_count": len(additions),
        "original_field_pair_count": len(base_pairs) + len(additions),
        "original_manifest_json": render(additions).decode("utf-8"),
        "original_manifest_bytes": len(render(additions)),
        "original_manifest_sha256": hashlib.sha256(render(additions)).hexdigest(),
        "control_manifest_json": render([]).decode("utf-8"),
        "payload_utf8": payload.decode("utf-8"),
        "observed_revision": "rev-ddmin",
        "max_oracle_calls": MAX_ORACLE_CALLS,
    }

    if not (
        control["verdict"] == PASS
        and control["original"]["status"] == "ACCEPT"
        and control["mutant"]["status"] == "ACCEPT"
    ):
        report.update(
            status="CONTROL_FAILED",
            one_minimal=None,
            repeat_result=None,
            oracle_calls=oracle_calls,
            module_verify_calls=2 * oracle_calls,
            elapsed_seconds=round(time.perf_counter() - started, 6),
        )
        return report

    # Reserve one of the total calls for an independent final rerun.  The two
    # observations above also count against the experiment's fixed budget.
    reduction = ddmin(
        additions,
        lambda candidate: observe(candidate)["verdict"],
        max_calls=MAX_ORACLE_CALLS - oracle_calls - 1,
    )
    remaining = reduction.pop("reduced_input")
    minimized = render(remaining)
    repeat = observe(remaining)
    status = reduction["status"]
    one_minimal = reduction["one_minimal"]
    if one_minimal is True and original_observation["verdict"] != FAIL:
        status = "ORIGINAL_NOT_REPRODUCED"
        one_minimal = None
    elif one_minimal is True and repeat["verdict"] != FAIL:
        status = "REPEAT_FAILED"
        one_minimal = None
    elif status == "ONE_MINIMAL_VERIFIED":
        # PASS is the experiment's completion status.  The underlying
        # differential must still be FAIL: these labels describe different
        # things and are reported separately.
        status = PASS

    # The fresh single-deletion observations immediately precede the rerun.
    # Keep their production outcomes as inspectable evidence, not just labels.
    deletion_count = len(reduction["single_deletion_verdicts"])
    deletion_observations = (
        observations[-1 - deletion_count : -1] if deletion_count else []
    )
    report.update(
        status=status,
        reduction_status=reduction["status"],
        one_minimal=one_minimal,
        reduction=reduction,
        remaining_duplicates=remaining,
        minimized_duplicate_count=len(remaining),
        minimized_field_pair_count=len(base_pairs) + len(remaining),
        removed_duplicate_count=len(additions) - len(remaining),
        minimized_manifest_json=minimized.decode("utf-8"),
        minimized_manifest_bytes=len(minimized),
        minimized_manifest_sha256=hashlib.sha256(minimized).hexdigest(),
        single_deletion_observations=deletion_observations,
        repeat_result=repeat,
        oracle_calls=oracle_calls,
        module_verify_calls=2 * oracle_calls,
        elapsed_seconds=round(time.perf_counter() - started, 6),
    )
    return report


def _load_module(path: Path, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ValueError(f"Cannot load Python module: {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--original",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "scripts" / "provider_packet_contract.py",
    )
    parser.add_argument("--mutant", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=20261206)
    args = parser.parse_args()
    report = run_reduction(
        _load_module(args.original, "reduction_original"),
        _load_module(args.mutant, "reduction_mutant"),
        args.seed,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == PASS else 1


if __name__ == "__main__":
    raise SystemExit(main())
