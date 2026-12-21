"""Fail-closed loopback-only HTTP client for BCE guest consume/observe checks."""
import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
ALLOWED_SCHEMES = frozenset({"http", "https"})


class _FailClosedParser(argparse.ArgumentParser):
    """ArgumentParser that raises ValueError so main() can fail closed with JSON."""

    def error(self, message):
        raise ValueError(message)


def validate_loopback_url(url):
    """Validate that url is http/https on a loopback host with port 1024..65535."""
    if not isinstance(url, str) or not url or url != url.strip():
        raise ValueError("non_loopback_endpoint")
    parsed = urllib.parse.urlparse(url)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("non_loopback_endpoint") from exc
    if (
        parsed.scheme not in ALLOWED_SCHEMES
        or parsed.hostname not in LOOPBACK_HOSTS
        or port is None
        or not (1024 <= port <= 65535)
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("non_loopback_endpoint")
    return url


def build_url(base_url, path):
    """Construct and validate a loopback-only request URL from base_url and path."""
    validate_loopback_url(base_url)
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or path.startswith("//")
        or "://" in path
    ):
        raise ValueError("invalid_path")
    base = urllib.parse.urlparse(base_url)
    prefix = base.path.rstrip("/") if base.path and base.path != "/" else ""
    full_url = f"{base.scheme}://{base.netloc}{prefix}{path}"
    validate_loopback_url(full_url)
    return full_url


def _request_json(url, *, method, body=None, timeout_s=10.0):
    """Send an HTTP request without proxy env overrides and parse a JSON object."""
    validate_loopback_url(url)
    if not isinstance(timeout_s, (int, float)) or isinstance(timeout_s, bool) or timeout_s <= 0:
        raise ValueError("invalid_timeout")
    data = None
    headers = {"Accept": "application/json"}
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout_s) as resp:
        status = getattr(resp, "status", 200)
        if not (200 <= status < 300):
            raise ValueError(f"http_status_{status}")
        raw = resp.read().decode("utf-8")
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("invalid_json_payload")
    return payload


def consume(base_url, path, target, *, method="POST", timeout_s=10.0):
    """Send a consume request for target and require consumed=True in the JSON response."""
    if not isinstance(target, str) or not target.strip():
        raise ValueError("missing_target")
    if method not in ("POST", "GET"):
        raise ValueError("invalid_method")
    url = build_url(base_url, path)
    body = {"target": target} if method == "POST" else None
    payload = _request_json(url, method=method, body=body, timeout_s=timeout_s)
    if payload.get("consumed") is not True:
        raise ValueError("consume_refused")
    return {
        "consumed": True,
        "target": target,
        "response": payload,
        "admission": "HELD",
    }


def observe(base_url, path, *, timeout_s=10.0):
    """Send a GET inventory request and require an items list in the JSON response."""
    url = build_url(base_url, path)
    payload = _request_json(url, method="GET", body=None, timeout_s=timeout_s)
    items = payload.get("items")
    if not isinstance(items, list):
        raise ValueError("invalid_inventory_payload")
    return {
        "items": items,
        "count": len(items),
        "admission": "HELD",
    }


def _build_parser():
    parser = _FailClosedParser(description="Loopback-only BCE guest consume/observe client")
    subparsers = parser.add_subparsers(dest="command", required=True)

    consume_parser = subparsers.add_parser("consume")
    consume_parser.add_argument("--base-url", default="http://127.0.0.1:18080")
    consume_parser.add_argument("--path", default="/api/v1/consume")
    consume_parser.add_argument("--target", required=True)
    consume_parser.add_argument("--method", default="POST", choices=("POST", "GET"))
    consume_parser.add_argument("--timeout-s", type=float, default=10.0)

    observe_parser = subparsers.add_parser("observe")
    observe_parser.add_argument("--base-url", default="http://127.0.0.1:18080")
    observe_parser.add_argument("--path", default="/api/v1/inventory")
    observe_parser.add_argument("--timeout-s", type=float, default=10.0)

    return parser


def main(argv=None):
    """CLI entrypoint; fails closed with exit code 2 and JSON error payload."""
    try:
        parser = _build_parser()
        args = parser.parse_args(argv)
        if args.command == "consume":
            result = consume(
                args.base_url,
                args.path,
                args.target,
                method=args.method,
                timeout_s=args.timeout_s,
            )
        elif args.command == "observe":
            result = observe(
                args.base_url,
                args.path,
                timeout_s=args.timeout_s,
            )
        else:
            raise ValueError("unknown_command")
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as exc:
        error_msg = str(exc) or type(exc).__name__
        print(json.dumps({"error": error_msg, "admission": "HELD"}, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
