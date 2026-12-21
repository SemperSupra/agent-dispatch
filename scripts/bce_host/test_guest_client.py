"""Offline unit tests for BCE loopback-only guest client."""
import contextlib
import http.server
import io
import json
from pathlib import Path
import sys
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bce_guest_client as client


class _StubHandler(http.server.BaseHTTPRequestHandler):
    routes = {}
    requests_seen = []

    def log_message(self, format, *args):
        return

    def _handle(self, method):
        length = int(self.headers.get("Content-Length") or "0")
        raw_body = self.rfile.read(length).decode("utf-8") if length > 0 else ""
        self.requests_seen.append((method, self.path, raw_body))
        handler_spec = self.routes.get((method, self.path))
        if handler_spec is None:
            status, payload = 404, json.dumps({"error": "not_found"})
        elif callable(handler_spec):
            status, payload = handler_spec(raw_body)
        else:
            status, payload = handler_spec
        body_bytes = payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body_bytes)))
        self.end_headers()
        self.wfile.write(body_bytes)

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")


class GuestClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._server = http.server.HTTPServer(("127.0.0.1", 0), _StubHandler)
        cls._port = cls._server.server_address[1]
        cls._base_url = f"http://127.0.0.1:{cls._port}"
        cls._thread = threading.Thread(target=cls._server.serve_forever, daemon=True)
        cls._thread.start()

    @classmethod
    def tearDownClass(cls):
        cls._server.shutdown()
        cls._server.server_close()
        cls._thread.join(timeout=5)

    def setUp(self):
        _StubHandler.routes = {}
        _StubHandler.requests_seen = []

    def _run_cli(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = client.main(argv)
        return code, json.loads(buf.getvalue())

    def test_consume_post_and_get_success(self):
        def _consume_post(raw_body):
            req_json = json.loads(raw_body)
            return 200, {"consumed": True, "occurrence_id": req_json["target"]}

        _StubHandler.routes[("POST", "/api/v1/consume")] = _consume_post
        _StubHandler.routes[("GET", "/api/v1/consume")] = (200, {"consumed": True, "mode": "get"})

        code, out = self._run_cli([
            "consume",
            "--base-url",
            self._base_url,
            "--path",
            "/api/v1/consume",
            "--target",
            "occ-123",
            "--timeout-s",
            "5",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(out["consumed"], True)
        self.assertEqual(out["target"], "occ-123")
        self.assertEqual(out["admission"], "HELD")
        self.assertEqual(out["response"]["occurrence_id"], "occ-123")

        code_get, out_get = self._run_cli([
            "consume",
            "--base-url",
            self._base_url,
            "--path",
            "/api/v1/consume",
            "--target",
            "occ-get",
            "--method",
            "GET",
        ])
        self.assertEqual(code_get, 0)
        self.assertEqual(out_get["consumed"], True)
        self.assertEqual(out_get["target"], "occ-get")
        self.assertEqual(out_get["admission"], "HELD")
        self.assertEqual(out_get["response"]["mode"], "get")

    def test_observe_empty_and_non_empty_inventory(self):
        _StubHandler.routes[("GET", "/api/v1/inventory")] = (200, {"items": []})
        code, out = self._run_cli([
            "observe",
            "--base-url",
            self._base_url,
            "--path",
            "/api/v1/inventory",
            "--timeout-s",
            "5",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(out, {"items": [], "count": 0, "admission": "HELD"})

        _StubHandler.routes[("GET", "/api/v1/inventory")] = (
            200,
            {"items": [{"id": "a1"}, {"id": "a2"}]},
        )
        code, out = self._run_cli([
            "observe",
            "--base-url",
            self._base_url,
        ])
        self.assertEqual(code, 0)
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["items"], [{"id": "a1"}, {"id": "a2"}])
        self.assertEqual(out["admission"], "HELD")

    def test_consume_refusal_fails_closed(self):
        _StubHandler.routes[("POST", "/api/v1/consume")] = (200, {"consumed": False, "reason": "denied"})
        code, out = self._run_cli([
            "consume",
            "--base-url",
            self._base_url,
            "--target",
            "occ-refused",
        ])
        self.assertEqual(code, 2)
        self.assertEqual(out["admission"], "HELD")
        self.assertEqual(out["error"], "consume_refused")

        _StubHandler.routes[("POST", "/api/v1/consume")] = (409, {"consumed": False})
        code_http, out_http = self._run_cli([
            "consume",
            "--base-url",
            self._base_url,
            "--target",
            "occ-409",
        ])
        self.assertEqual(code_http, 2)
        self.assertEqual(out_http["admission"], "HELD")
        self.assertIn("error", out_http)

    def test_non_loopback_url_rejected(self):
        for valid_url in (
            "http://127.0.0.1:18080",
            "https://localhost:8443",
            "http://[::1]:1024",
            "http://127.0.0.1:65535",
        ):
            self.assertEqual(client.validate_loopback_url(valid_url), valid_url)

        bad_urls = (
            "http://example.com:18080",
            "http://10.0.0.5:18080",
            "http://127.0.0.2:18080",
            "http://127.0.0.1:80",
            "http://127.0.0.1:1023",
            "http://127.0.0.1",
            "ftp://127.0.0.1:18080",
            "http://user@127.0.0.1:18080",
            "not-a-url",
        )
        for bad_url in bad_urls:
            with self.assertRaisesRegex(ValueError, "non_loopback_endpoint"):
                client.validate_loopback_url(bad_url)
            code, out = self._run_cli([
                "observe",
                "--base-url",
                bad_url,
            ])
            self.assertEqual(code, 2)
            self.assertEqual(out["admission"], "HELD")
            self.assertEqual(out["error"], "non_loopback_endpoint")

    def test_invalid_json_and_invalid_args_fail_closed(self):
        _StubHandler.routes[("GET", "/api/v1/inventory")] = (200, "not-json{")
        code, out = self._run_cli([
            "observe",
            "--base-url",
            self._base_url,
        ])
        self.assertEqual(code, 2)
        self.assertEqual(out["admission"], "HELD")
        self.assertIn("error", out)

        code_bad_args, out_bad_args = self._run_cli(["consume"])
        self.assertEqual(code_bad_args, 2)
        self.assertEqual(out_bad_args["admission"], "HELD")
        self.assertIn("error", out_bad_args)


if __name__ == "__main__":
    unittest.main(verbosity=2)
