import http.client
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time


def request(port, method, path, token=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=25)
    try:
        headers = {} if token is None else {"X-API-Key": token}
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def main():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    token = secrets.token_hex(32)
    with tempfile.TemporaryDirectory(prefix="winbot-smoke-") as session_root:
        env = dict(os.environ, WINBOT_API_TOKEN=token, WINBOT_SESSION_ROOT=session_root)
        with subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "main:app", "--host", "127.0.0.1",
             "--port", str(port), "--no-access-log"],
            env=env,
        ) as server:
            try:
                deadline = time.monotonic() + 25
                while True:
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("WinBot did not start")
                    try:
                        status, _ = request(port, "GET", "/version", token)
                        if status != 200:
                            raise RuntimeError(f"WinBot version returned {status}")
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.25)

                for bad_token in (None, secrets.token_hex(32)):
                    if request(port, "GET", "/version", bad_token)[0] != 401:
                        raise RuntimeError("WinBot accepted a missing or incorrect key")
                status, health = request(port, "GET", "/health", token)
                if (status != 200 or health.get("status") not in {"ok", "degraded"}
                        or not health.get("os", "").startswith("Windows")
                        or not isinstance(health.get("uptime_seconds"), int)):
                    raise RuntimeError("WinBot returned an invalid native Windows health report")
                status, denial = request(port, "POST", "/control", token)
                if status != 403 or denial != {
                    "detail": "CONTROL_AUTHORITY_NOT_ADMITTED", "action_performed": False,
                }:
                    raise RuntimeError("WinBot control interlock was not verified")
                print("WINBOT_API_SMOKE_PASS: native Windows health, API key and control denial")
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait(timeout=10)
        print("WINBOT_API_SERVER_STOPPED")


if __name__ == "__main__":
    main()
