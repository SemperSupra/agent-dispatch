#!/usr/bin/env python3
"""Read-only, offline cross-venue lifecycle diagnostics for one bounded work trace.

Reads only local, owner-private JSONL extracts of agent-dispatch.lifecycle-event/v1.
No provider access, network calls, log upload, secrets, or acceptance decisions.
Events are observations, not proof of admission, effect, cleanup or authorization.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
import pathlib
import re
import stat
import sys

SCHEMA = "agent-dispatch.lifecycle-event/v1"
OUTPUT = "agent-dispatch.lifecycle-diagnostic/v1"
TRACE = re.compile(r"[a-f0-9]{64}\Z")
ATOM = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
STAGES = ("admission", "dispatch", "execution", "observation", "reconciliation", "retirement")
EVENTS = frozenset(("started", "completed", "failed", "heartbeat", "worker_heartbeat"))
SOURCES = frozenset(("sidecar", "product", "runner", "observer", "coordinator"))
MAX_FILE_BYTES = 524288
MAX_EVENTS = 500
MAX_SOURCES = 5


def _atom(value: object, field: str, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or not ATOM.fullmatch(value):
        raise ValueError(f"invalid {field}")
    return value


def _time(value: object) -> datetime:
    if not isinstance(value, str) or not 1 <= len(value) <= 64:
        raise ValueError("invalid event timestamp")
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("invalid event timestamp") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("naive event timestamp refused")
    return dt.astimezone(timezone.utc)


def _read_private(path: pathlib.Path) -> str:
    """Bounded fd-bound source; refuse symlinks, hardlinks and group-readable logs."""
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or before.st_mode & 0o077 or not 0 < before.st_size <= MAX_FILE_BYTES):
        raise ValueError("unsafe diagnostic source")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(fd)
        expected = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        current = (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)
        if current != expected or opened.st_nlink != 1 or not stat.S_ISREG(opened.st_mode):
            raise ValueError("diagnostic input replaced before reading")
        chunks = []
        remaining = MAX_FILE_BYTES + 1
        while remaining:
            part = os.read(fd, remaining)
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        raw = b"".join(chunks)
        after_fd = os.fstat(fd)
        after_path = path.lstat()
        for state in (after_fd, after_path):
            observed = (state.st_dev, state.st_ino, state.st_size, state.st_mtime_ns, state.st_ctime_ns)
            if observed != expected or state.st_nlink != 1 or not stat.S_ISREG(state.st_mode):
                raise ValueError("diagnostic source changed while reading")
        if len(raw) != before.st_size:
            raise ValueError("diagnostic source length changed")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("invalid event UTF-8") from exc
    finally:
        os.close(fd)


def _trace(row: dict) -> str | None:
    top = row.get("trace_id")
    nested = row.get("correlation")
    other = nested.get("trace_id") if isinstance(nested, dict) else None
    if top is not None and other is not None and top != other:
        raise ValueError("conflicting trace identities")
    value = top if top is not None else other
    if value is None:
        return None
    if not isinstance(value, str) or not TRACE.fullmatch(value):
        raise ValueError("invalid trace identity")
    return value


def _project(row: dict, source: str) -> dict:
    if row.get("schema") != SCHEMA:
        raise ValueError("unsupported event schema")
    stage = _atom(row.get("stage"), "stage")
    if stage not in STAGES:
        raise ValueError("unsupported event stage")
    event = _atom(row.get("event"), "event")
    if event not in EVENTS:
        raise ValueError("unsupported event type")
    phase = _atom(row.get("phase"), "phase")
    operation = _atom(row.get("operation_id"), "operation_id")
    detail = _atom(row.get("event_code"), "event_code", optional=True)
    outcome = _atom(row.get("outcome"), "outcome", optional=True)
    when = _time(row.get("timestamp"))
    result = {
        "source": source, "timestamp": when.isoformat().replace("+00:00", "Z"),
        "stage": stage, "phase": phase, "event": event, "operation_id": operation
    }
    if detail is not None:
        result["event_code"] = detail
    if outcome is not None:
        result["outcome"] = outcome
    sequence = row.get("sequence")
    if sequence is not None:
        if type(sequence) is not int or sequence < 1:
            raise ValueError("invalid event sequence")
        result["sequence"] = sequence
    return result


def reconstruct(inputs: list[tuple[str, pathlib.Path]], trace_id: str,
                *, as_of: datetime | None = None, max_heartbeat_age_seconds: int = 90,
                max_heartbeat_gap_seconds: int = 90, max_future_skew_seconds: int = 5) -> dict:
    if not isinstance(trace_id, str) or not TRACE.fullmatch(trace_id):
        raise ValueError("invalid trace selector")
    if (type(max_heartbeat_age_seconds) is not int
            or not 1 <= max_heartbeat_age_seconds <= 3600):
        raise ValueError("invalid heartbeat-age threshold")
    if (type(max_heartbeat_gap_seconds) is not int
            or not 1 <= max_heartbeat_gap_seconds <= 3600):
        raise ValueError("invalid heartbeat-gap threshold")
    if (type(max_future_skew_seconds) is not int
            or not 0 <= max_future_skew_seconds <= 300):
        raise ValueError("invalid future-time allowance")
    if not 1 <= len(inputs) <= MAX_SOURCES:
        raise ValueError("invalid diagnostic source count")
    source_names = [name for name, _ in inputs]
    if len(set(source_names)) != len(source_names) or any(name not in SOURCES for name in source_names):
        raise ValueError("invalid/duplicate diagnostic source role")
    now = as_of or datetime.now(timezone.utc)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("naive diagnostic as-of refused")
    now = now.astimezone(timezone.utc)
    timeline = []
    heartbeats = {name: 0 for name in source_names}
    matches = {name: 0 for name in source_names}
    observed_stages = set()
    live_operations: dict[tuple[str, str], dict] = {}
    future_sources: set[str] = set()
    regressed_sources: set[str] = set()
    heartbeat_gap_sources: set[str] = set()
    prior_source_time: dict[str, datetime] = {}
    for source, path in inputs:
        text = _read_private(pathlib.Path(path))
        prior_sequence = None
        for line in text.splitlines():
            if len(line) > 4096:
                raise ValueError("diagnostic event too large")
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError("invalid diagnostic JSONL") from exc
            if not isinstance(row, dict):
                raise ValueError("diagnostic row must be an object")
            selected = _trace(row)
            if selected != trace_id:
                continue
            item = _project(row, source)
            sequence = item.get("sequence")
            if sequence is not None:
                if prior_sequence is not None and sequence <= prior_sequence:
                    raise ValueError("event sequence is not increasing")
                prior_sequence = sequence
            matches[source] += 1
            if len(timeline) >= MAX_EVENTS:
                raise ValueError("diagnostic event count exceeds bound")
            timeline.append(item)
            observed_stages.add(item["stage"])
            if item["event"] in ("heartbeat", "worker_heartbeat"):
                heartbeats[source] += 1
            # No cross-source total order or verified event origin is inferred.
            when = _time(item["timestamp"])
            if when > now + timedelta(seconds=max_future_skew_seconds):
                future_sources.add(source)
            if (source in prior_source_time and
                    when < prior_source_time[source] - timedelta(seconds=max_future_skew_seconds)):
                regressed_sources.add(source)
            prior_source_time[source] = when
            key = (source, item["operation_id"])
            operation = live_operations.setdefault(key, {
                "first_start": None, "pulses": [], "last": None, "when": None,
                "terminal": False,
            })
            if item["event"] == "started" and operation["first_start"] is None:
                operation["first_start"] = when
            if item["event"] in ("heartbeat", "worker_heartbeat"):
                operation["pulses"].append(when)
            # HLIB emits phase-level "completed" at debug detail with no
            # operation outcome. It is not a terminal operation decision.
            operation["terminal"] = (
                item["event"] == "failed" or
                (item["event"] == "completed" and "outcome" in item) or
                item.get("event_code") == "reconciliation.session_receipt_committed"
            )
            operation["last"], operation["when"] = item, when
    stale = []
    active = []
    for (source, op_id), operation in live_operations.items():
        last, when = operation["last"], operation["when"]
        if operation["terminal"]:
            first = operation["first_start"]
            if first is not None and when >= first:
                points = [first, *operation["pulses"], when]
                if any((next_time - prior_time).total_seconds() > max_heartbeat_gap_seconds
                       for prior_time, next_time in zip(points, points[1:])):
                    heartbeat_gap_sources.add(source)
            continue
        if source in future_sources or source in regressed_sources:
            continue
        age = (now - when).total_seconds()
        if age > max_heartbeat_age_seconds:
            stale.append(source)
        else:
            active.append(source)
    missing = [stage for stage in STAGES if stage not in observed_stages]
    no_matches = [name for name in source_names if not matches[name]]
    if future_sources or regressed_sources:
        state = "SOURCE_TIME_UNTRUSTED"
    elif stale:
        state = "LIVENESS_STALE_OR_LOST"
    elif heartbeat_gap_sources:
        state = "OBSERVABILITY_DEGRADED"
    elif missing or no_matches:
        state = "OBSERVATION_INCOMPLETE"
    else:
        state = "CORRELATED_OBSERVATION_ONLY"
    return {
        "schema": OUTPUT, "trace_id": trace_id, "classification": state,
        "as_of_utc": now.isoformat().replace("+00:00", "Z"),
        "heartbeat_age_threshold_seconds": max_heartbeat_age_seconds,
        "heartbeat_gap_threshold_seconds": max_heartbeat_gap_seconds,
        "future_clock_skew_allowance_seconds": max_future_skew_seconds,
        "source_counts": matches, "heartbeat_counts": heartbeats,
        "stages_observed": [x for x in STAGES if x in observed_stages],
        "stages_missing": missing,
        "source_roles_missing_events": no_matches,
        "stale_operation_sources": sorted(set(stale)),
        "active_operation_sources": sorted(set(active)),
        "heartbeat_gap_sources": sorted(heartbeat_gap_sources),
        "future_event_sources": sorted(future_sources),
        "source_time_regression_sources": sorted(regressed_sources),
        "timeline": timeline,
        "ordering_scope": "per_source_only_cross_host_clock_not_causal",
        "source_authenticity_proven": False, "admission_proven": False,
        "provider_effect_proven": False, "native_execution_proven": False,
        "reconciliation_accepted": False,
        "data_handling": "allowlisted_projection_no_raw_payloads",
    }


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", action="append", required=True, metavar="ROLE=PRIVATE_FILE",
                   help="local mode-0600 JSONL extract; role: sidecar/product/runner/observer/coordinator; repeat")
    p.add_argument("--trace-id", required=True, help="exact lowercase 64-hex correlation trace")
    p.add_argument("--max-heartbeat-age-seconds", type=int, default=90)
    p.add_argument("--max-heartbeat-gap-seconds", type=int, default=90)
    p.add_argument("--max-future-skew-seconds", type=int, default=5)
    p.add_argument("--as-of", help="optional timezone-qualified ISO timestamp (for reproducible audit)")
    a = p.parse_args()
    try:
        inputs = []
        for raw in a.source:
            role, sep, path = raw.partition("=")
            if not sep or not path:
                raise ValueError("invalid source selector")
            inputs.append((role, pathlib.Path(path)))
        as_of = _time(a.as_of) if a.as_of else None
        result = reconstruct(inputs, a.trace_id, as_of=as_of,
                             max_heartbeat_age_seconds=a.max_heartbeat_age_seconds,
                             max_heartbeat_gap_seconds=a.max_heartbeat_gap_seconds,
                             max_future_skew_seconds=a.max_future_skew_seconds)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except (OSError, ValueError):
        print("ERROR: diagnostic input/contract refused; no acceptance implied", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
