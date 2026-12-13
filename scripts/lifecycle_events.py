"""Sanitized diagnostic events on the existing Sidecar stderr stream."""
from __future__ import annotations

import atexit
from contextvars import ContextVar
from datetime import datetime, timezone
from functools import wraps
import hashlib
import io
import json
import os
import queue
import re
import sys
import threading
import time
from typing import Any
from uuid import uuid4

_SCHEMA = "agent-dispatch.lifecycle-event/v1"
_LEVELS = {"off": 0, "error": 1, "info": 2, "debug": 3}
_MAX_DROPPED_EVENTS = (1 << 32) - 1
_ACTIVE: ContextVar[_Operation | None] = ContextVar("lifecycle_operation", default=None)
_DISPATCH_OUTCOMES = {
    "accepted": "provider_acknowledged",
    "dispatched": "provider_acknowledged",
    "already-dispatched": "existing_execution",
    "native-history-requires-reconciliation": "reconciliation_required",
    "claim-held": "claim_held",
    "claim-unknown": "unknown",
    "dispatch-unknown": "unknown",
    "claim-consumed-revalidation-denied": "revalidation_denied",
    "dispatch-failed": "dispatch_failed",
}
_FAILURE_OUTCOMES = {"dispatch_failed", "revalidation_denied", "unknown", "reconciliation_required",
                     "native_listener_failed"}
_OBSERVATION_OUTCOMES = {
    "provider-terminal": "provider_terminal",
    "nonterminal": "provider_nonterminal",
    "unknown": "unknown",
}
_BOUNDARY_KINDS = frozenset({"capability", "authority", "state", "atomic_dispatch_claim", "workflow_input_contract",
                             "jules_source", "starting_revision", "history_binding_required",
                             "provider_workflow_not_found", "assignment_or_claim_contract"})


def _settings() -> tuple[str, int]:
    level = os.environ.get("AD_LIFECYCLE_LEVEL", "info").strip().lower()
    raw_interval = os.environ.get("AD_HEARTBEAT_INTERVAL_SECONDS", "30").strip()
    interval = int(raw_interval) if re.fullmatch(r"[0-9]{1,4}", raw_interval) else 30
    return (level if level in _LEVELS else "info", interval if interval <= 3600 else 30)


def _mapping(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _string(value: Any, pattern: str) -> str | None:
    return value if isinstance(value, str) and re.fullmatch(pattern, value) else None


class _StderrSink:
    """Bounded diagnostic delivery, independent of operation and heartbeat threads."""

    def __init__(self) -> None:
        self.pending = queue.Queue(maxsize=256)
        self.closed = threading.Event()
        self.dropped = 0
        self.lock = threading.Lock()
        self.worker: threading.Thread | None = None

    def enqueue(self, stream, event: dict) -> None:
        with self.lock:
            if self.closed.is_set():
                return
            if self.worker is None:
                worker = threading.Thread(target=self._drain, name="dispatch-diagnostic-sink", daemon=True)
                try:
                    worker.start()
                except RuntimeError:
                    self._drop(1)
                    return
                self.worker = worker
            try:
                self.pending.put_nowait((stream, event))
            except queue.Full:
                self._drop(1)

    def _drop(self, count: int) -> None:
        self.dropped = min(self.dropped + count, _MAX_DROPPED_EVENTS)

    def _drain(self) -> None:
        while not self.closed.is_set() or not self.pending.empty():
            try:
                stream, event = self.pending.get(timeout=0.05)
            except queue.Empty:
                continue
            with self.lock:
                lost, self.dropped = self.dropped, 0
            if lost:
                event = {**event, "dropped_events": lost}
            try:
                # A full pipe can block this daemon. Avoid buffered stream locks
                # so the interpreter can still exit when its drain budget expires.
                fd = stream.fileno()
                data = memoryview(_line(event).encode("utf-8"))
                while data:
                    written = os.write(fd, data)
                    if written <= 0:
                        raise OSError("diagnostic write made no progress")
                    data = data[written:]
            except (AttributeError, OSError, TypeError, ValueError):
                with self.lock:
                    self._drop(lost + 1)

    def close(self) -> None:
        with self.lock:
            self.closed.set()
            worker = self.worker
        if worker is not None:
            worker.join(timeout=0.25)


_STDERR_SINK = _StderrSink()


def _close_stderr_sink() -> None:
    _STDERR_SINK.close()


def _reset_after_fork() -> None:
    global _STDERR_SINK, _ACTIVE
    # Inherited locks and workers belong to the parent process.
    _STDERR_SINK = _StderrSink()
    _ACTIVE = ContextVar("lifecycle_operation", default=None)


atexit.register(_close_stderr_sink)
if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_after_fork)


def _line(event: dict) -> str:
    return json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n"


def _write(event: dict) -> None:
    stream = sys.stderr
    # In-process memory captures keep immediate readback without sink I/O.
    if type(stream) is io.StringIO:
        try:
            stream.write(_line(event))
        except ValueError:
            pass
    else:
        _STDERR_SINK.enqueue(stream, event)


class _Operation:
    def __init__(self, stage: str, phase_name: str, level: str, interval: int, component: str):
        self.stage, self.phase_name, self.level, self.interval = stage, phase_name, level, interval
        self.component = component
        self.operation_id = uuid4().hex
        self.started = time.monotonic()
        self.stopped = threading.Event()
        self.lock = threading.RLock()
        self.identities: dict[str, Any] = {}
        self.thread = None

    def emit(self, event: str, level: str, **fields: Any) -> None:
        if _LEVELS[level] > _LEVELS[self.level]:
            return
        with self.lock:
            if event == "heartbeat" and self.stopped.is_set():
                return
            record = {
                "schema": _SCHEMA,
                "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "component": self.component, "stage": self.stage, "phase": self.phase_name,
                "operation_id": self.operation_id, "event": event, "level": level,
                **self.identities, **fields,
            }
            if event != "heartbeat" or self.level == "debug":
                record["elapsed_ms"] = int((time.monotonic() - self.started) * 1000)
            _write(record)

    def heartbeat(self) -> None:
        while not self.stopped.wait(self.interval):
            self.emit("heartbeat", "info")

    def start(self) -> None:
        self.emit("started", "info")
        if self.interval and _LEVELS[self.level] >= _LEVELS["info"]:
            thread = threading.Thread(target=self.heartbeat, name="dispatch-lifecycle", daemon=True)
            try:
                thread.start()
            except RuntimeError:
                return
            self.thread = thread

    def stop(self) -> None:
        with self.lock:
            self.stopped.set()
        if self.thread is not None:
            self.thread.join(timeout=0.1)

    def result(self, value: Any) -> str:
        data = _mapping(value)
        receipt = _mapping(data.get("receipt"))
        claim = _mapping(data.get("claim"))
        assignments = data.get("assignments")
        exact = _mapping(assignments[0]) if isinstance(assignments, list) and len(assignments) == 1 else {}
        observed = exact or data
        run = _mapping(observed.get("native_state"))
        runs = observed.get("runs")
        if not run and isinstance(runs, list) and len(runs) == 1:
            run = _mapping(runs[0])
        run_id = run.get("id")
        if type(run_id) is int and 0 < run_id < 10**20:
            run_id = str(run_id)
        native_run_id = _string(run_id, r"[1-9][0-9]{0,19}")
        claim_sha = _string(receipt.get("request_commit_sha") or claim.get("request_commit_sha"), r"[a-f0-9]{40}")
        request_sha = _string(data.get("request_sha256"), r"[a-f0-9]{64}")
        boundary_kind = _mapping(data.get("boundary_request")).get("kind")
        attempt = run.get("run_attempt")
        with self.lock:
            if native_run_id:
                self.identities["native_run_id"] = native_run_id
                if type(attempt) is int and 0 < attempt < 10**9:
                    self.identities["attempt"] = attempt
                status = run.get("status")
                if status in ("queued", "in_progress", "pending", "requested", "waiting", "completed"):
                    self.identities["native_status"] = status
                conclusion = run.get("conclusion")
                if conclusion in ("success", "failure", "timed_out", "startup_failure", "cancelled"):
                    self.identities["native_conclusion"] = conclusion
            if claim_sha:
                self.identities["claim_commit_sha"] = claim_sha
            if request_sha:
                self.identities["request_sha256"] = request_sha
            if isinstance(boundary_kind, str) and boundary_kind in _BOUNDARY_KINDS:
                self.identities["boundary_kind"] = boundary_kind

        if self.stage == "dispatch":
            status = receipt.get("status")
            return _DISPATCH_OUTCOMES.get(status, "dispatch_result_observed") if isinstance(status, str) else "dispatch_result_observed"
        if self.stage == "reconciliation":
            observation = _mapping(observed.get("observation"))
            if observed.get("execution_disposition") == "not-executed":
                return "independently_verified_not_executed"
            if observed.get("receipt_verification") == "pass":
                if observation.get("acceptance") == "accepted":
                    return "owner_accepted"
                return "independently_verified"
            state = observation.get("state")
            if isinstance(state, str) and state in _OBSERVATION_OUTCOMES:
                return _OBSERVATION_OUTCOMES[state]
            if data.get("reconciliation_required") is True:
                return "reconciliation_required"
        if self.component == "admission-operator":
            return "grant_changed" if data.get("changed") is True else "grant_unchanged"
        if self.component == "podman-windows-job":
            return {"GUARD_PASSED": "native_guard_verified",
                    "PASSED": "native_restore_verified",
                    "NOT_EXECUTED_RESOURCE_GATE": "native_resource_gate",
                    "NOT_EXECUTED_PREREQUISITE": "native_prerequisite_gate"}.get(data.get("execution_outcome"), "unknown")
        if self.component == "podman-windows-listener":
            return "native_listener_exited" if value == 0 else "native_listener_failed"
        binding = _mapping(data.get("binding"))
        if binding.get("status") in ("blocked", "unbound", "noop", "not-applicable"):
            return "binding_" + binding["status"].replace("-", "_")
        return "observed"


def operation(stage: str, phase_name: str, *, component: str = "sidecar"):
    """Wrap a Sidecar operation without changing its response or authority path."""
    def decorate(function):
        @wraps(function)
        def wrapped(*args, **kwargs):
            level, interval = _settings()
            if level == "off":
                return function(*args, **kwargs)
            op = _Operation(stage, phase_name, level, interval, component)
            operation_context = _ACTIVE
            token = operation_context.set(op)
            event, severity, outcome = "failed", "error", "operation_interrupted"
            op.start()
            try:
                result = function(*args, **kwargs)
                if _ACTIVE is not operation_context:
                    return result  # A fork-only child is unwinding the parent wrapper.
                outcome = op.result(result)
                if outcome in _FAILURE_OUTCOMES:
                    event, severity = "failed", "error"
                else:
                    event, severity = "completed", "info"
                return result
            except Exception:
                if _ACTIVE is operation_context:
                    outcome = "admission_refused" if op.phase_name == "authorize" else "operation_failed"
                raise
            finally:
                if _ACTIVE is operation_context:
                    op.stop()
                    operation_context.reset(token)
                    op.emit(event, severity, outcome=outcome)
        return wrapped
    return decorate


def phase(name: str) -> None:
    """Change the reported step. Calls supply fixed labels, never request text."""
    op = _ACTIVE.get()
    if op is not None:
        with op.lock:
            if op.phase_name == name:
                return
            op.phase_name = name
            op.emit("started", "debug")


def _trace_key(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def bind_admitted(workset_ref: str, delegation_id: str, assignment_id: str | None) -> None:
    """Attach the exact scoped assignment after its authority check succeeds."""
    op = _ACTIVE.get()
    if op is None or not all(_string(value, r"[!-~]{1,4096}") for value in (workset_ref, delegation_id)):
        return
    with op.lock:
        op.identities["delegation_trace_id"] = _trace_key(workset_ref, delegation_id)
        if _string(assignment_id, r"[!-~]{1,4096}"):
            op.identities["trace_id"] = _trace_key(workset_ref, delegation_id, assignment_id)


def bind_claim(
    claim_commit_sha: str | None,
    request_sha256: str | None,
    *,
    dispatch_scope: tuple[str, str, str] | None = None,
) -> None:
    """Link an authenticated claim and its original trace to the current operation."""
    op = _ACTIVE.get()
    if op is not None:
        with op.lock:
            if value := _string(claim_commit_sha, r"[a-f0-9]{40}"):
                op.identities["claim_commit_sha"] = value
            if value := _string(request_sha256, r"[a-f0-9]{64}"):
                op.identities["request_sha256"] = value
            if (dispatch_scope is not None and len(dispatch_scope) == 3
                    and all(_string(part, r"[!-~]{1,4096}") for part in dispatch_scope)):
                dispatch_trace = _trace_key(*dispatch_scope)
                if dispatch_trace != op.identities.get("trace_id"):
                    op.identities["dispatch_trace_id"] = dispatch_trace


def bind_native_run(run_id: str, attempt: int) -> None:
    op = _ACTIVE.get()
    if op is not None and _string(run_id, r"[1-9][0-9]{0,19}") and type(attempt) is int and 0 < attempt < 10**9:
        with op.lock:
            op.identities.update(native_run_id=run_id, attempt=attempt)


def bind_assignment_source(assignment_sha256: str, source_sha: str) -> None:
    """Correlate a verified assignment and source without recording its envelope."""
    op = _ACTIVE.get()
    if op is not None and _string(assignment_sha256, r"[a-f0-9]{64}") and _string(source_sha, r"[a-f0-9]{40}"):
        with op.lock:
            op.identities.update(assignment_sha256=assignment_sha256, source_sha=source_sha)
