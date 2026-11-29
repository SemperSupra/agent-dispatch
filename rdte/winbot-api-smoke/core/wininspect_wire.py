"""Pure WinInspect wire admission; not desktop or peer authorization."""

import json
import math

RELEASE_PROTOCOL = "0.3.0"
CANDIDATE_PROTOCOL = "0.4.0"
OBSERVER_METHODS = frozenset({
    "observer.capabilities", "observer.open", "observer.poll",
})
# Candidate integration is read-only and narrower than the daemon.
CANDIDATE_METHODS = OBSERVER_METHODS | frozenset({
    "daemon.capabilities", "daemon.status", "daemon.health",
    "window.listTop", "window.getInfo", "window.findRegex",
    "screen.capture", "screen.desktopInfo", "ui.inspect", "events.poll",
})


def select_protocol(mode, method, params):
    if mode not in (RELEASE_PROTOCOL, CANDIDATE_PROTOCOL):
        raise RuntimeError("Unsupported WinInspect protocol version")
    if method.startswith("observer.") and method not in OBSERVER_METHODS:
        raise RuntimeError("Unsupported WinInspect observer method")
    if mode == RELEASE_PROTOCOL and method in OBSERVER_METHODS:
        raise RuntimeError("WinInspect observer requires explicit v0.5 candidate")
    if mode == CANDIDATE_PROTOCOL and method not in CANDIDATE_METHODS:
        raise RuntimeError("WinInspect candidate method not admitted")
    if "protocol_version" in params and params["protocol_version"] != mode:
        raise RuntimeError("Conflicting WinInspect protocol version")
    return mode


def verify_hello(hello, mode):
    if (mode not in (RELEASE_PROTOCOL, CANDIDATE_PROTOCOL)
            or not isinstance(hello, dict)
            or hello.get("type") != "hello"
            or hello.get("version") != mode
            or "nonce" in hello):
        raise RuntimeError("WinInspect daemon hello is invalid or incompatible")


def verify_response(response, request_id, is_observer=False):
    if (not isinstance(response, dict)
            or response.get("id") != request_id
            or type(response.get("ok")) is not bool):
        if is_observer:
            raise RuntimeError("WinInspect observer correlation failed")
        raise RuntimeError("WinInspect response correlation/status invalid")


def validate_inspection(result):
    if (not isinstance(result, dict)
            or not isinstance(result.get("elements"), list)
            or not isinstance(result.get("target_epoch"), str)
            or not result["target_epoch"].startswith("v1:")
            or not 5 <= len(result["target_epoch"]) <= 192):
        raise RuntimeError("WinInspect v0.5 inspection envelope invalid")
    return result


# Local consumer resource bound, not an upstream protocol version change.
MAX_JSON_NESTING = 512


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON member")
        result[key] = value
    return result


def _reject_constant(_):
    raise ValueError("nonfinite JSON number")


def _finite_float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("nonfinite JSON number")
    return number


def _check_nesting(value):
    # Iterator stack scales with depth, not the number of sibling elements.
    stack = [iter(value.values())]
    while stack:
        try:
            child = next(stack[-1])
        except StopIteration:
            stack.pop()
            continue
        if isinstance(child, (dict, list)):
            if len(stack) >= MAX_JSON_NESTING:
                raise ValueError("JSON nesting limit exceeded")
            stack.append(iter(child.values() if isinstance(child, dict) else child))


def decode_frame_payload(payload: bytes) -> dict:
    """Accept one unambiguous UTF-8 JSON object without echoing peer content."""
    try:
        result = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
        if not isinstance(result, dict):
            raise ValueError("expected JSON object")
        _check_nesting(result)
    except (ValueError, RecursionError):
        raise RuntimeError("Invalid WinInspect JSON object frame") from None
    return result
