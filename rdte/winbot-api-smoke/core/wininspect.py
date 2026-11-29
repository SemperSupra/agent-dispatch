"""Bounded same-guest WinInspect client used by WinBot.

This module is the single transport seam for the embedded WinInspect daemon.
It preserves the literal-loopback-only authority boundary established by PR #79
and exposes thin wrappers for the released v0.4.4 contract plus an explicit
read-only v0.5 candidate preflight.

It is not a capability registry, broker, or alternate control plane.
"""

from __future__ import annotations

import json
import math
import os
import socket
import struct
import subprocess
import time
import uuid

from .wininspect_wire import (
    CANDIDATE_PROTOCOL,
    OBSERVER_METHODS,
    decode_frame_payload,
    select_protocol,
    validate_inspection,
    verify_hello,
    verify_response,
)

WININSPECT_BASELINE_VERSION = "0.4.4"
WININSPECT_PROTOCOL_VERSION = "0.3.0"
WININSPECT_SOURCE_COMMIT = "e11fb014e7fca5ddc6e450975f4db45913b452d3"
WININSPECT_PROJECTION_SHA256 = "4ad5e2c29613c79ebe7f3a46aa6a6b071457d4f93b3b7cb43f86642429118257"

_WININSPECT_DAEMON_DIR = os.environ.get(
    "WINBOT_WININSPECT_DIR",
    os.environ.get("WINBOT_SESSION_ROOT", r"C:\WinBot"),
)
_WININSPECTD_PATH = os.path.join(
    _WININSPECT_DAEMON_DIR, "tools", "wininspect", "wininspectd.exe"
)
_WININSPECT_HOST = os.environ.get("WINBOT_WININSPECT_HOST", "127.0.0.1")
_WININSPECT_PORT = int(os.environ.get("WINBOT_WININSPECT_PORT", "1985"))
_WININSPECT_TIMEOUT = float(os.environ.get("WINBOT_WININSPECT_TIMEOUT", "5.0"))
# Set only in a workcell running the v0.5 candidate. Packaged v0.4.4
# deployments keep the baseline protocol until their artifact pin changes.
_WININSPECT_WIRE_VERSION = os.environ.get(
    "WINBOT_WININSPECT_PROTOCOL_VERSION", WININSPECT_PROTOCOL_VERSION
)
_LOCAL_WININSPECT_HOSTS = {"127.0.0.1", "::1"}
MAX_MESSAGE_SIZE = 10 * 1024 * 1024

_wininspect_daemon_proc = None


def _wininspect_local_bind() -> str:
    """Resolve the configured local host to an equally bounded loopback bind."""
    return "::1" if _WININSPECT_HOST.lower() == "::1" else "127.0.0.1"


def _wininspect_daemon_args() -> list[str]:
    """Return bounded same-guest daemon launch arguments."""
    return [
        _WININSPECTD_PATH,
        "--headless",
        "--bind",
        _wininspect_local_bind(),
        "--no-discovery",
        "--no-mdns",
    ]


def _wininspect_host_is_local() -> bool:
    """Accept only literal loopback; DNS resolution must not widen authority."""
    return _WININSPECT_HOST.lower() in _LOCAL_WININSPECT_HOSTS


def _probe_wininspect_daemon() -> str:
    """Distinguish verified hello, refused port, and incompatible/unavailable peer."""
    if not _wininspect_host_is_local():
        return "unavailable"
    try:
        select_protocol(_WININSPECT_WIRE_VERSION, "daemon.capabilities", {})
        deadline = time.monotonic() + 1.0
        with socket.create_connection(
            (_WININSPECT_HOST, _WININSPECT_PORT), timeout=_remaining_timeout(deadline)
        ) as sock:
            verify_hello(_read_frame(sock, deadline), _WININSPECT_WIRE_VERSION)
            return "ready"
    except ConnectionRefusedError:
        return "absent"
    except (RuntimeError, ValueError, UnicodeError):
        return "incompatible"
    except OSError:
        return "unavailable"


def _wininspect_daemon_ready() -> bool:
    """Require a versioned hello; TCP accept alone is not readiness."""
    return _probe_wininspect_daemon() == "ready"


def _ensure_wininspect_daemon() -> bool:
    """Start the bounded same-guest daemon if necessary."""
    global _wininspect_daemon_proc

    if not _wininspect_host_is_local():
        return False
    observed = _probe_wininspect_daemon()
    if observed == "ready":
        return True
    # Candidate binaries must be staged and started by the qualification
    # workcell; never auto-launch the released binary for v0.5.
    if _WININSPECT_WIRE_VERSION == CANDIDATE_PROTOCOL or observed != "absent":
        return False
    if (
        _wininspect_daemon_proc is not None
        and _wininspect_daemon_proc.poll() is None
    ):
        return False
    if not os.path.exists(_WININSPECTD_PATH):
        return False

    try:
        _wininspect_daemon_proc = subprocess.Popen(
            _wininspect_daemon_args(),
            creationflags=subprocess.CREATE_NO_WINDOW,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if _wininspect_daemon_ready():
                return True
            if _wininspect_daemon_proc.poll() is not None:
                return False
            time.sleep(0.25)
        return False
    except Exception:
        return False


def _remaining_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if not math.isfinite(remaining) or remaining <= 0:
        raise TimeoutError("WinInspect I/O deadline exceeded")
    return remaining


def _recv_exact(sock: socket.socket, size: int, deadline: float | None = None) -> bytes:
    """Receive exactly size bytes within the shared deadline, or fail closed."""
    chunks = bytearray()
    while len(chunks) < size:
        if deadline is not None:
            sock.settimeout(_remaining_timeout(deadline))
        chunk = sock.recv(size - len(chunks))
        if not chunk:
            raise RuntimeError("WinInspect connection closed while reading frame")
        chunks.extend(chunk)
    if deadline is not None:
        _remaining_timeout(deadline)
    return bytes(chunks)


def _read_frame(sock: socket.socket, deadline: float | None = None) -> dict:
    """Read one uncompressed length-prefixed WinInspect JSON frame."""
    header = _recv_exact(sock, 4, deadline)
    raw_length = struct.unpack("!I", header)[0]
    length = raw_length & 0x7FFFFFFF
    if length > MAX_MESSAGE_SIZE:
        raise RuntimeError(f"WinInspect frame too large: {length}")
    if raw_length & 0x80000000:
        # WinBot never negotiates compressed responses. Accepting a compressed
        # frame without implementing the upstream zlib framing would create an
        # ambiguous parser path, so fail closed instead.
        raise RuntimeError("Compressed WinInspect frames are not negotiated by WinBot")
    payload = _recv_exact(sock, length, deadline)
    return decode_frame_payload(payload)


def request(method: str, params: dict | None = None) -> dict:
    """Send one RPC request through the bounded same-guest TCP transport."""
    if not _wininspect_host_is_local():
        raise RuntimeError(
            "Remote WinInspect transport is not authorized by this client; "
            "configure a literal loopback host or add an authenticated remote transport."
        )
    if not math.isfinite(_WININSPECT_TIMEOUT) or _WININSPECT_TIMEOUT <= 0:
        raise RuntimeError("Invalid WinInspect I/O timeout")
    request_id = f"winbot-{uuid.uuid4().hex[:12]}"
    rpc_params = dict(params or {})
    # All RPCs on a candidate use the same version; callers cannot override it.
    is_observer = method in OBSERVER_METHODS
    rpc_params["protocol_version"] = select_protocol(
        _WININSPECT_WIRE_VERSION, method, rpc_params
    )
    payload = {"id": request_id, "method": method, "params": rpc_params}
    try:
        data = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (ValueError, TypeError, RecursionError):
        raise RuntimeError("Invalid WinInspect request JSON") from None
    if len(data) > MAX_MESSAGE_SIZE:
        raise RuntimeError(f"WinInspect request too large: {len(data)}")

    if not _ensure_wininspect_daemon():
        raise RuntimeError("Local WinInspect daemon is not ready")

    deadline = time.monotonic() + _WININSPECT_TIMEOUT
    with socket.create_connection(
        (_WININSPECT_HOST, _WININSPECT_PORT), timeout=_remaining_timeout(deadline)
    ) as sock:
        verify_hello(_read_frame(sock, deadline), _WININSPECT_WIRE_VERSION)
        sock.settimeout(_remaining_timeout(deadline))
        sock.sendall(struct.pack("!I", len(data)) + data)
        response = _read_frame(sock, deadline)

    verify_response(response, request_id, is_observer)
    if not response["ok"]:
        error = response.get("error") or {}
        if is_observer:
            code = error.get("code") if isinstance(error, dict) else None
            allowed = {
                "E_OBSERVER_OVERFLOW", "E_OBSERVER_GAP",
                "E_OBSERVER_STALE_SOURCE", "E_OBSERVER_INVALID_CURSOR",
                "E_OBSERVER_UNSUPPORTED", "E_ACCESS_DENIED", "E_BAD_REQUEST",
            }
            raise ObserverRPCError(code if isinstance(code, str) and code in allowed else "E_OBSERVER_UNKNOWN")
        if _WININSPECT_WIRE_VERSION == CANDIDATE_PROTOCOL:
            raise RuntimeError("WinInspect candidate request rejected")
        message = error.get("message") if isinstance(error, dict) else None
        raise RuntimeError(str(message or error or "WinInspect request failed"))
    return response["result"] if "result" in response else {}


# Read-only observer v0 is additive; it is not enabled by a v0.4.4 installation.
OBSERVER_CONTRACT = "wininspect.observer.read.v0"
OBSERVER_EVENT_CONTRACT = "observer.portable.v0"
OBSERVER_MAX_SAFE_SEQUENCE = (1 << 53) - 1
OBSERVER_KEYS = {"contract", "stream", "source", "sequence", "status", "kind"}


class ObserverRPCError(RuntimeError):
    """Normalized observer failure with an untrusted-server-safe diagnostic."""

    def __init__(self, code: str):
        self.code = code
        super().__init__("WinInspect observer request rejected")


def _observer_sequence(value) -> int:
    if type(value) not in (int, float) or not 0 <= value <= OBSERVER_MAX_SAFE_SEQUENCE:
        raise RuntimeError("Invalid WinInspect observer sequence")
    if int(value) != value:
        raise RuntimeError("Invalid WinInspect observer sequence")
    return int(value)


def observer_capabilities() -> dict:
    """Discover a versioned read-only producer; registration is not event delivery."""
    value = request("observer.capabilities")
    if not isinstance(value, dict) or value.get("contract") != OBSERVER_CONTRACT:
        raise RuntimeError("Invalid WinInspect observer capability contract")
    fields = ("contract", "source", "runtime", "state", "event_delivery", "scope",
              "target_identity", "actuation_authority", "max_batch", "retention")
    if value.get("actuation_authority") is not False:
        raise RuntimeError("Invalid WinInspect observer capability authority")
    return {field: value[field] for field in fields if field in value}


def observer_open() -> dict:
    """Acquire a generation-scoped cursor, not a control lease or target identity."""
    value = request("observer.open")
    if not isinstance(value, dict) or value.get("contract") != OBSERVER_CONTRACT:
        raise RuntimeError("Invalid WinInspect observer open contract")
    stream = value.get("stream")
    if (not isinstance(stream, str) or not 1 <= len(stream) <= 96
            or value.get("cursor_mode") != "explicit_stream_and_offset"):
        raise RuntimeError("Invalid WinInspect observer open contract")
    return {
        "contract": OBSERVER_CONTRACT, "stream": stream,
        "after_sequence": _observer_sequence(value.get("after_sequence")),
        "cursor_mode": "explicit_stream_and_offset",
    }


def observer_poll(stream: str, after_sequence: int, max_events: int = 32) -> dict:
    """Read a bounded immutable event batch; caller must reinspect on cursor loss."""
    if not isinstance(stream, str) or not 1 <= len(stream) <= 96:
        raise RuntimeError("Invalid WinInspect observer cursor")
    if (type(after_sequence) is not int
            or not 0 <= after_sequence <= OBSERVER_MAX_SAFE_SEQUENCE):
        raise RuntimeError("Invalid WinInspect observer cursor")
    if type(max_events) is not int or not 1 <= max_events <= 128:
        raise RuntimeError("Invalid WinInspect observer batch")
    value = request("observer.poll", {
        "stream": stream, "after_sequence": after_sequence, "max_events": max_events,
    })
    if not isinstance(value, dict) or value.get("contract") != OBSERVER_CONTRACT:
        raise RuntimeError("Invalid WinInspect observer poll contract")
    events = value.get("events")
    status = value.get("status")
    if (status not in ("idle", "observed") or not isinstance(events, list)
            or len(events) > max_events or (status == "idle") != (not events)
            or value.get("reinspect_required") is not False):
        raise RuntimeError("Invalid WinInspect observer poll contract")
    last = after_sequence
    next_seq = _observer_sequence(value.get("next_sequence"))
    if next_seq < after_sequence:
        raise ObserverRPCError("E_OBSERVER_GAP")
    accepted = []
    for event in events:
        if not isinstance(event, dict) or set(event) != OBSERVER_KEYS:
            raise RuntimeError("Invalid WinInspect observer event")
        seq = _observer_sequence(event.get("sequence"))
        if (event.get("contract") != OBSERVER_EVENT_CONTRACT
                or event.get("stream") != stream
                or event.get("source") != "win32.setwineventhook"
                or event.get("status") != "observed"
                or event.get("kind") not in (
                    "window.created", "window.shown", "window.hidden",
                    "window.destroyed", "window.location_changed",
                    "window.focused", "window.foreground_changed",
                )):
            raise RuntimeError("Invalid WinInspect observer event")
        if seq != last + 1 or seq > next_seq:
            raise ObserverRPCError("E_OBSERVER_GAP")
        accepted.append(dict(event, sequence=seq))
        last = seq
    if last != next_seq:
        raise ObserverRPCError("E_OBSERVER_GAP")
    return {
        "contract": OBSERVER_CONTRACT, "status": status,
        "next_sequence": next_seq, "events": accepted, "reinspect_required": False,
    }


# Thin v0.4.4 contract wrappers. These intentionally do not reinterpret
# upstream semantics or create a second capability model.

def capabilities() -> dict:
    return request("daemon.capabilities")


def list_windows() -> list:
    result = request("window.listTop")
    return result if isinstance(result, list) else []


def window_info(hwnd: str) -> dict:
    return request("window.getInfo", {"hwnd": hwnd})


def find_windows(title_regex: str = ".*", class_regex: str = ".*") -> list:
    result = request(
        "window.findRegex",
        {"title_regex": title_regex, "class_regex": class_regex},
    )
    return result if isinstance(result, list) else []


def ensure_foreground(hwnd: str) -> dict:
    return request("window.ensureForeground", {"hwnd": hwnd})


def inspect_ui(hwnd: str) -> list | dict:
    result = request("ui.inspect", {"hwnd": hwnd})
    if _WININSPECT_WIRE_VERSION == CANDIDATE_PROTOCOL:
        return validate_inspection(result)
    return result if isinstance(result, list) else []


def invoke_ui(hwnd: str, automation_id: str) -> dict:
    return request(
        "ui.invoke",
        {"hwnd": hwnd, "automation_id": automation_id},
    )


_BUTTONS = {"left": 0, "right": 1, "middle": 2}


def mouse_click(x: int, y: int, button: str = "left") -> dict:
    if button not in _BUTTONS:
        raise ValueError(f"unsupported mouse button: {button}")
    return request(
        "input.mouseClick",
        {"x": x, "y": y, "button": _BUTTONS[button]},
    )


def type_text(text: str) -> dict:
    return request("input.text", {"text": text})


def hotkey(keys: str) -> dict:
    return request("input.hotkey", {"keys": keys})
