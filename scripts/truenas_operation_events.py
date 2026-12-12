#!/usr/bin/env python3
"""Secret-free structured O&M events for a bounded TrueNAS session runner.

NDJSON observations are not authority, authentication, or provider-effect proof.
The source receipt and independent observer remain authoritative. There is no
network emitter and neither process stdout nor exception bodies are logged.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import math
import os
import pathlib
import re
import sys
import time
from uuid import uuid4

SCHEMA = "agent-dispatch.lifecycle-event/v1"
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_LEVELS = {"quiet": 0, "error": 1, "info": 2, "debug": 3}
_DETAIL = {"minimal": 0, "normal": 1, "verbose": 2}
_PHASES = frozenset({"dispatch", "execution", "observation", "reconciliation", "retirement"})
_KINDS = frozenset({"transition", "heartbeat", "diagnostic"})
_SAFE_CODES = re.compile(r"^[a-z][a-z0-9_.-]{1,95}$")


def _identifier(value: str, name: str) -> str:
    if not isinstance(value, str) or _ID.fullmatch(value) is None:
        raise ValueError(f"invalid telemetry {name}")
    return value


@dataclass(frozen=True)
class EventPolicy:
    event_verbosity: str = "normal"
    log_level: str = "error"
    heartbeat_verbosity: str = "normal"
    heartbeat_seconds: float = 30.0
    event_min_interval_seconds: float = 0.0
    log_min_interval_seconds: float = 0.0

    def __post_init__(self):
        if self.event_verbosity not in _DETAIL or self.log_level not in _LEVELS:
            raise ValueError("invalid telemetry event/log verbosity")
        if self.heartbeat_verbosity not in _DETAIL:
            raise ValueError("invalid telemetry heartbeat verbosity")
        interval = self.heartbeat_seconds
        if isinstance(interval, bool) or not isinstance(interval, (float, int)) or not math.isfinite(interval) or not 1 <= interval <= 300:
            raise ValueError("telemetry heartbeat seconds must be within 1..300")
        for value in (self.event_min_interval_seconds, self.log_min_interval_seconds):
            if (isinstance(value, bool) or not isinstance(value, (int, float)) or
                    not math.isfinite(value) or not 0 <= value <= 300):
                raise ValueError("telemetry sampling seconds must be within 0..300")


@dataclass(frozen=True)
class Correlation:
    trace_id: str | None = None
    work_id: str | None = None
    delegation_id: str | None = None
    assignment_id: str | None = None
    attempt_id: str | None = None

    def payload(self, session_id: str) -> dict[str, str]:
        result = {}
        for name in ("trace_id", "work_id", "delegation_id", "assignment_id", "attempt_id"):
            value = getattr(self, name)
            if value is not None:
                result[name] = _identifier(value, name)
        if "trace_id" not in result:
            result["trace_id"] = _identifier(session_id, "session_id")
            result["trace_scope"] = "session_only"
        else:
            result["trace_scope"] = "caller_supplied_unverified"
        return result


class EventStream:
    """Exclusive single-attempt append-only writer; mandatory records cannot be silenced."""

    def __init__(self, path: pathlib.Path, *, session_id: str, manifest_sha256: str,
                 policy: EventPolicy | None = None, correlation: Correlation | None = None):
        self.policy = policy or EventPolicy()
        self.session_id = _identifier(session_id, "session_id")
        if not isinstance(manifest_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", manifest_sha256):
            raise ValueError("invalid telemetry manifest digest")
        self.manifest_sha256 = manifest_sha256
        self.correlation = (correlation or Correlation()).payload(session_id)
        self.started = time.monotonic()
        self.sequence = 0
        self.operation_id = uuid4().hex
        self.next_optional = 0.0
        self.next_log = 0.0
        self.optional_suppressed = 0
        path = pathlib.Path(path)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        self.handle = os.fdopen(fd, "w", encoding="utf-8", buffering=1)

    def update_policy(self, policy: EventPolicy) -> None:
        if not isinstance(policy, EventPolicy):
            raise ValueError("invalid telemetry policy")
        self.policy = policy
        self.emit("telemetry.policy_changed", "observation")

    def emit(self, code: str, phase: str, *, capsule_id: str | None = None,
             status: str | None = None, mandatory: bool = True,
             kind: str = "transition", diagnostic: str | None = None,
             elapsed_seconds: float | None = None) -> None:
        if (phase not in _PHASES or kind not in _KINDS or
                not isinstance(code, str) or _SAFE_CODES.fullmatch(code) is None):
            raise ValueError("invalid telemetry phase/event")
        if capsule_id is not None:
            _identifier(capsule_id, "capsule_id")
        if status is not None:
            _identifier(status, "status")
        if diagnostic is not None:
            _identifier(diagnostic, "diagnostic")
        now = time.monotonic()
        if not mandatory:
            if self.policy.event_verbosity == "minimal" or now < self.next_optional:
                self.optional_suppressed += 1
                return
            self.next_optional = now + self.policy.event_min_interval_seconds
        if elapsed_seconds is not None and (not isinstance(elapsed_seconds, (int, float))
                or isinstance(elapsed_seconds, bool) or not math.isfinite(elapsed_seconds)
                or elapsed_seconds < 0):
            raise ValueError("invalid telemetry elapsed")
        self.sequence += 1
        level = "debug" if kind == "heartbeat" else (
            "error" if status in ("FAILED", "UNCERTAIN", "NOT_PROVEN") else "info")
        event_type = ("heartbeat" if kind == "heartbeat" else
                      "failed" if level == "error" else
                      "started" if code.endswith(("started", "selected", "prepared")) else "completed")
        record = {
            "schema": SCHEMA,
            "sequence": self.sequence,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "elapsed_ms": int((now - self.started) * 1000),
            "component": "truenas-session-runner",
            "operation_id": self.operation_id,
            "event": event_type,
            "event_code": code,
            "stage": phase,
            "phase": code.partition(".")[2],
            "level": level,
            "kind": kind,
            "session_id": self.session_id,
            "manifest_sha256": self.manifest_sha256,
            "admission_proven": False, "effect_proven": False,
            "correlation": self.correlation,
        }
        if code in ("telemetry.policy_effective", "telemetry.policy_changed"):
            record["policy"] = {
                "event_verbosity": self.policy.event_verbosity,
                "log_level": self.policy.log_level,
                "heartbeat_verbosity": self.policy.heartbeat_verbosity,
                "heartbeat_seconds": self.policy.heartbeat_seconds,
                "event_min_interval_seconds": self.policy.event_min_interval_seconds,
                "log_min_interval_seconds": self.policy.log_min_interval_seconds,
            }
        if code == "reconciliation.session_classified":
            record["optional_events_suppressed"] = self.optional_suppressed
        if capsule_id is not None:
            record["capsule_id"] = capsule_id
        if status is not None:
            record["status"] = status
            record["outcome"] = status.lower()
        if diagnostic is not None and self.policy.event_verbosity == "verbose":
            record["diagnostic_code"] = diagnostic
        if elapsed_seconds is not None and (kind != "heartbeat" or self.policy.heartbeat_verbosity != "minimal"):
            record["observed_wait_seconds"] = round(elapsed_seconds, 3)
        line = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
        self.handle.write(line + "\n")
        self.handle.flush()
        if mandatory and kind != "heartbeat":
            os.fsync(self.handle.fileno())
        if _LEVELS[self.policy.log_level] >= _LEVELS[level] and (
                level == "error" or now >= self.next_log):
            if level != "error":
                self.next_log = now + self.policy.log_min_interval_seconds
            print(json.dumps({"schema": SCHEMA, "sequence": self.sequence,
                              "component": "truenas-session-runner",
                              "operation_id": self.operation_id,
                              "event": event_type, "event_code": code,
                              "stage": phase, "phase": code.partition(".")[2],
                              "trace_id": self.correlation["trace_id"]},
                             sort_keys=True), file=sys.stderr)

    def heartbeat(self, capsule_id: str, elapsed_seconds: float) -> None:
        self.emit("execution.heartbeat", "execution", capsule_id=capsule_id,
                  status="RUNNING", kind="heartbeat", elapsed_seconds=elapsed_seconds)

    def close(self) -> None:
        self.handle.close()
