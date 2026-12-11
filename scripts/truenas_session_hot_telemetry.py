#!/usr/bin/env python3
"""Exact-profile, loopback-only read observer for disposable hot-pair telemetry.

The documented public reporting.realtime event does not include a source
sample timestamp. A newly delivered event is not proof of metric age.
"""
from __future__ import annotations

import pathlib
import time

from truenas_middleware_ddp_probe import WebSocket
from truenas_session_hot_observer import digest, VERSION
from truenas_session_hot_resources import project_guest_memory
from truenas_session_manifest import SessionError

PATH = "/api/v26.0.0"
COLLECTION = 'reporting.realtime:{"interval":2}'
MAX_MESSAGES = 96
MAX_FRAME = 1024 * 1024
METHODS = frozenset({"auth.login_ex", "system.version", "system.host_id",
                     "system.info", "core.subscribe", "core.unsubscribe"})


class DeadlineSocket(WebSocket):
    """Reuse the existing WebSocket implementation with bounded reads."""
    def __init__(self, port, tls, deadline):
        self.deadline = deadline
        super().__init__("127.0.0.1", port, path=PATH,
                         timeout=min(5, self.remaining()), tls=tls)

    def remaining(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise SessionError("telemetry deadline exhausted")
        return left

    def _read_exact(self, n):
        if not 0 <= n <= MAX_FRAME:
            raise SessionError("telemetry frame exceeds bound")
        data = bytearray()
        while len(data) < n:
            self.sock.settimeout(min(5, self.remaining()))
            part = self.sock.recv(n - len(data))
            if not part:
                raise EOFError("telemetry connection closed")
            data.extend(part)
        return bytes(data)

    def _read_until(self, marker, limit):
        data = bytearray()
        while marker not in data:
            self.sock.settimeout(min(5, self.remaining()))
            part = self.sock.recv(4096)
            if not part:
                raise EOFError("telemetry handshake closed")
            data.extend(part)
            if len(data) > limit:
                raise SessionError("telemetry handshake exceeds bound")
        return bytes(data)


def collect(ws, password, expected, deadline, *, clock=time.monotonic):
    """Collect on one authenticated connection; no server error body retained."""
    seq = 0
    received = 0

    def receive():
        nonlocal received
        if clock() >= deadline or received >= MAX_MESSAGES:
            raise SessionError("telemetry observation budget exhausted")
        received += 1
        msg = ws.recv_json()
        if clock() >= deadline or not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            raise SessionError("invalid or late telemetry message")
        if msg.get("method") == "notify_unsubscribed":
            params = msg.get("params")
            if isinstance(params, dict) and params.get("collection") == COLLECTION and params.get("error") is not None:
                raise SessionError("reporting subscription terminated with error")
        return msg

    def call(method, params):
        nonlocal seq
        if method not in METHODS or clock() >= deadline:
            raise SessionError("telemetry method or deadline refused")
        seq += 1
        ws.send_json({"jsonrpc": "2.0", "id": seq, "method": method, "params": params})
        while True:
            msg = receive()
            if msg.get("id") != seq:
                continue
            if msg.get("error") is not None or "result" not in msg:
                raise SessionError("telemetry RPC failed")
            return msg["result"]

    def identity():
        if call("system.version", []) != "TrueNAS-" + VERSION:
            raise SessionError("telemetry target version mismatch")
        host_id = call("system.host_id", [])
        info = call("system.info", [])
        if not isinstance(host_id, str) or not host_id or not isinstance(info, dict) or info.get("boottime") is None:
            raise SessionError("telemetry guest identity incomplete")
        observed = {"guest_identity_sha256": digest(host_id),
                    "boot_identity_sha256": digest(info["boottime"]),
                    "guest_installed_memory_bytes": info.get("physmem")}
        if any(observed[key] != expected.get(key) for key in observed):
            raise SessionError("telemetry guest or boot identity mismatch")
        return observed

    auth = call("auth.login_ex", [{"mechanism": "PASSWORD_PLAIN",
                                  "username": "truenas_admin", "password": password}])
    if not isinstance(auth, dict) or auth.get("response_type") != "SUCCESS":
        raise SessionError("telemetry authentication refused")
    identity()
    subscription = call("core.subscribe", [COLLECTION])
    if not isinstance(subscription, str) or not subscription or len(subscription) > 128:
        raise SessionError("invalid telemetry subscription identity")
    # Earlier notifications have been discarded while waiting for the
    # subscription acknowledgement. Accept only the exact collection.
    acknowledged = clock()
    while True:
        msg = receive()
        params = msg.get("params")
        if msg.get("method") != "collection_update" or not isinstance(params, dict):
            continue
        if params.get("collection") != COLLECTION or params.get("msg") != "added":
            continue
        projection = project_guest_memory(params.get("fields"), expected["guest_installed_memory_bytes"])
        delivered = clock()
        break
    call("core.unsubscribe", [subscription])
    identity()
    return {
        **projection,
        "guest_identity_sha256": expected["guest_identity_sha256"],
        "boot_identity_sha256": expected["boot_identity_sha256"],
        "event_transport_identity_bound": True,
        "post_subscription_event_observed": True,
        "delivery_delay_seconds": round(delivered - acknowledged, 6),
        "subscription_unsubscribe_acknowledged": True,
        "source_sample_age_proven": False,
        "event_identity_and_freshness_proven": False,
        "raw_rpc_retained": False,
        "resource_admission_inferred": False,
    }


def observe_memory(port, tls, password_file: pathlib.Path, expected, *, timeout=25):
    """Only for an existing disposable guest with externally established identity."""
    if type(port) is not int or not 1 <= port <= 65535 or type(tls) is not bool:
        raise SessionError("invalid disposable loopback binding")
    if type(timeout) is not int or not 5 <= timeout <= 30:
        raise SessionError("telemetry timeout outside bounded envelope")
    if password_file.is_symlink() or not password_file.is_file() or password_file.stat().st_size > 1024:
        raise SessionError("invalid disposable credential file")
    ws = None
    try:
        password = password_file.read_text(encoding="utf-8").strip()
        if not password:
            raise SessionError("missing disposable credential")
        deadline = time.monotonic() + timeout
        ws = DeadlineSocket(port, tls, deadline)
        return collect(ws, password, expected, deadline)
    except Exception as exc:
        # Never retain the server's error content or the credential.
        raise SessionError("guest telemetry refused: " + type(exc).__name__) from None
    finally:
        if ws is not None:
            try:
                ws.sock.settimeout(0.5)
            except OSError:
                pass
            ws.close()
