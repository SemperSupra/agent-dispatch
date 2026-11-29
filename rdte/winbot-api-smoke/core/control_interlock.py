"""P0 request-edge interlock for WinBot #110.

EXPERIMENT ONLY. Until WinBot has an independently trusted principal,
actual Windows desktop session identity and fenced control lease, every
mutating HTTP request and every WebSocket is denied. There is no environment,
shared API token, remote user_ack, or user-supplied mode override.
This request-edge protection does NOT qualify in-flight actuation/revocation.
"""
from __future__ import annotations

import json
from typing import Any, Awaitable, Callable

# Even nominally read-only desktop inspection leaks human/guest data.
# X-API-Key is shared transport auth, not an actor or session lease.
_PUBLIC_HEALTH_GET = frozenset({"/health", "/version", "/health/vnc"})


class ControlInterlockMiddleware:
    """Default-deny provisional interlock; not a production control broker."""

    def __init__(self, app: Callable[..., Awaitable[Any]]):
        self.app = app

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        kind = scope.get("type")
        if kind == "websocket":
            await send({"type": "websocket.close", "code": 4403})
            return
        if kind == "lifespan":
            await self.app(scope, receive, send)
            return
        if kind != "http":
            # Do not allow future custom ASGI scope kinds around the gate.
            raise RuntimeError("unsupported ASGI scope for control interlock")
        method = scope.get("method", "").upper()
        # Retain the literal ASGI path; never normalize a denied alias
        # into /ui or /health before authorization.
        path = scope.get("path", "")
        raw_path = scope.get("raw_path")
        canonical_raw = (raw_path is None or
                         (isinstance(raw_path, bytes) and
                          raw_path == path.encode("utf-8")))
        is_public_health = method in {"GET", "HEAD"} and canonical_raw and path in _PUBLIC_HEALTH_GET
        # Static-file forwarding is limited to canonical UI paths. Reject
        # dot segments, duplicate separators, escape encodings and Windows
        # path separators before a downstream mount/router can normalize them.
        ui_tail = path[len("/ui/"):] if path.startswith("/ui/") else None
        canonical_ui = canonical_raw and (path in {"/ui", "/ui/"} or (
            ui_tail is not None
            and all(seg not in {"", ".", ".."} for seg in ui_tail.split("/"))
            and not any(ch in ui_tail for ch in ("\\", "%", "\x00"))
        ))
        is_static_ui = method in {"GET", "HEAD"} and canonical_ui
        # OPTIONS is not automatically benign. Forwarding it would allow
        # future explicit OPTIONS actuator routes to bypass this edge gate.
        # CORS preflight stays denied until an independent browser policy is
        # qualified; do not let preflight headers supply control authority.
        if is_public_health or is_static_ui:
            await self.app(scope, receive, send)
            return
        payload = json.dumps({
            "detail": "CONTROL_AUTHORITY_NOT_ADMITTED",
            "action_performed": False,
        }).encode("utf-8")
        await send({
            "type": "http.response.start",
            "status": 403,
            "headers": [
                (b"content-type", b"application/json"),
                (b"cache-control", b"no-store"),
            ],
        })
        await send({"type": "http.response.body", "body": payload})
