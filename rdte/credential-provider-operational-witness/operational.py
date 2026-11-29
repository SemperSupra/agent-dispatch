#!/usr/bin/env python3
"""Public synthetic OpenBao non-dev operational witness; never use for live secrets."""
from __future__ import annotations
import hashlib
import http.server
import threading
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

IMAGE = "ghcr.io/openbao/openbao@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9"
NAME = "identity-provider-synthetic-witness"
URL = "https://127.0.0.1:18201"
checks = []
report = {"schema": "synthetic.openbao.nondev-operational/v1",
          "image": IMAGE, "synthetic_only": True, "private_product_tested": False,
          "secrets_in_report": False, "checks": checks, "result": "INCOMPLETE",
          "entrypoint": "/usr/bin/bao", "extra_container_capabilities": False}

def cmd(args, *, capture=True, timeout=120):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          stderr=subprocess.PIPE, timeout=timeout)

def ok(name, condition, detail=None):
    checks.append({"test": name, "result": "PASS" if condition else "FAIL", **({"detail": detail} if detail else {})})
    if not condition:
        raise RuntimeError("fixture check failed: " + name)

def req(method, path, token=None, body=None, wrapped=False):
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Vault-Token"] = token
    if wrapped:
        headers["X-Vault-Wrap-TTL"] = "60s"
    request = urllib.request.Request(URL + "/v1/" + path, method=method, data=data, headers=headers)
    try:
        with urllib.request.urlopen(request, context=ctx, timeout=8) as response:
            raw = response.read(200000)
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        exc.read(200000)
        return exc.code, {}

def require(name, result, accepted=(200, 204)):
    status, data = result
    ok(name, status in accepted, "HTTP %s" % status)
    return data

def start_server(base: Path):
    # Files are owned by the temporary runner user. The container uses the
    # same UID/GID rather than asking OpenBao to read world-writable keys.
    args = ["docker", "run", "--detach", "--name", NAME,
            "--user", f"{os.getuid()}:{os.getgid()}",
            "--publish", "127.0.0.1:18201:8200",
            "--volume", f"{base/'config'}:/openbao/config:ro",
            "--volume", f"{base/'storage'}:/openbao/file",
            "--entrypoint", "/usr/bin/bao",
            IMAGE, "server", "-config=/openbao/config/server.hcl"]
    cmd(args)
    for _ in range(60):
        try:
            status, _ = req("GET", "sys/health")
            if status in (200, 429, 472, 473, 501, 503):
                return
        except Exception:
            pass
        time.sleep(0.3)
    # This is before initialization, so there is no root token or unseal key
    # to disclose. Report only a bounded *category* and the nonsecret exit state.
    inspect = subprocess.run(["docker", "inspect", "--format", "{{.State.Status}}:{{.State.ExitCode}}", NAME],
                             text=True, capture_output=True, timeout=10)
    logs = subprocess.run(["docker", "logs", "--tail", "30", NAME],
                          text=True, capture_output=True, timeout=10)
    normalized=(logs.stdout+"\n"+logs.stderr).lower()
    category = "unclassified"
    for needle, label in [
        ("permission denied", "filesystem_permission"),
        ("operation not permitted", "container_privilege"),
        ("no such file or directory", "missing_path"),
        ("parse", "configuration_parser"),
        ("invalid configuration", "configuration_invalid"),
        ("unknown flag", "unsupported_flag"),
        ("error loading", "load_failure"),
        ("address already in use", "port_collision"),
        ("error initializing", "storage_initialization"),
        ("unable to", "startup_unavailable"),
    ]:
        if needle in normalized:
            category = label
            break
    report["startup_diagnostic"] = {
        "state": inspect.stdout.strip()[:100],
        "error_class": category,
        "log_bytes": len(normalized),
        "preinit_log_excerpt": normalized.replace(str(base).lower(), "<fixture>")[:500],
        "tls_listener_reached": False
    }
    raise RuntimeError("provider TLS server did not start: "+category)

def stop_server():
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True, timeout=30)

def prep_tls(base):
    config = base/"config"
    config.mkdir(mode=0o700)
    storage = base/"storage"
    storage.mkdir(mode=0o700)
    ext = config/"san.ext"
    ext.write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n")
    cmd(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-days", "1", "-keyout", str(config/"ca.key"), "-out", str(config/"ca.pem"),
         "-subj", "/CN=Synthetic OpenBao Test CA", "-addext", "basicConstraints=critical,CA:TRUE"])
    cmd(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(config/"server.key"), "-out", str(config/"server.csr"),
         "-subj", "/CN=localhost"])
    cmd(["openssl", "x509", "-req", "-in", str(config/"server.csr"),
         "-CA", str(config/"ca.pem"), "-CAkey", str(config/"ca.key"), "-CAcreateserial",
         "-out", str(config/"server.pem"), "-days", "1", "-extfile", str(ext)])
    (config/"server.hcl").write_text('''
ui = true
storage "pebbledb" { path = "/openbao/file" }
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_cert_file = "/openbao/config/server.pem"
  tls_key_file = "/openbao/config/server.key"
}
''')
    os.chmod(config/"server.key", 0o600)
    return storage

base_dir = tempfile.TemporaryDirectory(prefix="openbao-public-witness-")
base = Path(base_dir.name)
out = Path(__file__).parent/"results"
out.mkdir(exist_ok=True)
try:
    prep_tls(base)
    ctx = ssl.create_default_context(cafile=str(base/"config"/"ca.pem"))
    start_server(base)
    status, health = req("GET", "sys/health")
    ok("actual OpenBao is sealed before initialization", status in (501, 503), f"HTTP {status}")
    created = require("initialize file-backed provider", req("POST", "sys/init", body={"secret_shares": 1, "secret_threshold": 1}))
    root_token = created.get("root_token")
    unseal = created.get("keys", [None])[0]
    ok("initialization returned ephemeral credentials", bool(root_token and unseal))
    unlocked = require("unseal provider", req("POST", "sys/unseal", body={"key": unseal}))
    ok("unseal removed sealed status", unlocked.get("sealed") is False)
    status, health = req("GET", "sys/health")
    ok("verified TLS and active provider API", status == 200, f"version={health.get('version', 'unknown')}")
    report["provider_version"] = health.get("version", "unknown")
    # No TLS bypass is used for the verified provider API calls.
    require("mount synthetic KVv2", req("POST", "sys/mounts/test-kv", root_token, {"type":"kv","options":{"version":"2"}}))
    require("CAS zero creates first version", req("POST", "test-kv/data/item", root_token, {"options":{"cas":0},"data":{"sample":"synthetic-A"}}))
    stale_status, _ = req("POST", "test-kv/data/item", root_token, {"options":{"cas":0},"data":{"sample":"synthetic-overwrite"}})
    ok("stale compare-and-swap refused", stale_status in (400, 409), "HTTP %s" % stale_status)
    require("CAS one updates next version", req("POST", "test-kv/data/item", root_token, {"options":{"cas":1},"data":{"sample":"synthetic-B"}}))
    value = require("read current KVv2 version", req("GET", "test-kv/data/item", root_token))
    ok("version 2 preserved", value.get("data",{}).get("metadata",{}).get("version")==2 and value.get("data",{}).get("data",{}).get("sample")=="synthetic-B")
    # Only the existence and effect of a one-use wrapping handle is recorded.
    wrapped = require("wrapped read", req("GET", "test-kv/data/item", root_token, wrapped=True))
    wrapping = (wrapped.get("wrap_info") or {}).get("token")
    ok("one-use wrapping handle minted", isinstance(wrapping,str) and len(wrapping)>10)
    unwrapped = require("unwrap handle once", req("POST", "sys/wrapping/unwrap", wrapping, {}))
    ok("wrapped provider data recovered", unwrapped.get("data",{}).get("data",{}).get("sample")=="synthetic-B")
    second_status, _ = req("POST", "sys/wrapping/unwrap", wrapping, {})
    ok("replay of wrapping handle rejected", second_status >= 400, f"HTTP {second_status}")
    policy = 'path "test-kv/data/item" { capabilities = ["read"] }'
    require("write scoped ACL policy", req("PUT", "sys/policies/acl/synthetic-read", root_token, {"policy":policy}))
    child = require("issue scoped expiring service token", req("POST", "auth/token/create", root_token, {"policies":["synthetic-read"],"no_default_policy":True,"ttl":"60s","renewable":False}))
    child_token = child.get("auth",{}).get("client_token")
    ok("child bearer issued", isinstance(child_token,str) and len(child_token)>10)
    code, _ = req("GET", "test-kv/data/item", child_token)
    ok("child token reads allowed path", code==200, f"HTTP {code}")
    code, _ = req("POST", "test-kv/data/item", child_token, {"data":{"sample":"forbidden"}})
    ok("child token cannot write", code==403, f"HTTP {code}")
    require("parent revokes child token", req("POST", "auth/token/revoke", root_token, {"token": child_token}))
    code, _ = req("GET", "test-kv/data/item", child_token)
    ok("revoked token loses read access", code==403, f"HTTP {code}")
    require("mount synthetic PKI", req("POST", "sys/mounts/test-pki", root_token, {"type":"pki","config":{"max_lease_ttl":"1h"}}))
    ca = require("generate in-provider synthetic root CA", req("POST", "test-pki/root/generate/internal", root_token, {"common_name":"root.synthetic.invalid","ttl":"1h"}))
    pem = ca.get("data",{}).get("certificate","")
    ok("provider returned CA certificate", "BEGIN CERTIFICATE" in pem)
    (base/"root.pem").write_text(pem)
    role = {"allowed_domains":"synthetic.invalid","allow_subdomains":True,
            "allow_bare_domains":True,"client_flag":True,"server_flag":False,
            "max_ttl":"10m","key_type":"any"}
    require("define constrained client certificate role", req("POST", "test-pki/roles/client", root_token, role))
    cmd(["openssl","req","-new","-newkey","rsa:2048","-nodes","-sha256",
         "-keyout",str(base/"client.key"),"-out",str(base/"client.csr"),
         "-subj","/CN=agent.synthetic.invalid",
         "-addext","subjectAltName=DNS:agent.synthetic.invalid"])
    csr = (base/"client.csr").read_text()
    signed = require("sign worker-generated client CSR", req("POST", "test-pki/sign/client", root_token, {"csr":csr,"ttl":"5m"}))
    cert = signed.get("data",{}).get("certificate","")
    ok("certificate issued", "BEGIN CERTIFICATE" in cert)
    (base/"client.pem").write_text(cert)
    cmd(["openssl","verify","-CAfile",str(base/"root.pem"),str(base/"client.pem")])
    text = cmd(["openssl","x509","-in",str(base/"client.pem"),"-noout","-text"]).stdout.decode()
    ok("client EKU present", "TLS Web Client Authentication" in text and "TLS Web Server Authentication" not in text)
    # Actual relying service mTLS handshake, not just a leaf certificate check.
    # Its server certificate is signed by the separate temporary local test CA.
    # Client trust anchors ONLY the OpenBao PKI root for client authentication.
    class SyntheticMTLSHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/synthetic-health":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"synthetic_mtls":true}')
        def log_message(self, *args):
            return
    relying_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    relying_context.load_cert_chain(certfile=str(base/"config"/"server.pem"),
                                    keyfile=str(base/"config"/"server.key"))
    relying_context.load_verify_locations(cafile=str(base/"root.pem"))
    relying_context.verify_mode=ssl.CERT_REQUIRED
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), SyntheticMTLSHandler) as relying:
        port=relying.server_address[1]
        relying.socket=relying_context.wrap_socket(relying.socket, server_side=True)
        thread=threading.Thread(target=relying.serve_forever, daemon=True)
        thread.start()
        try:
            url=f"https://127.0.0.1:{port}/synthetic-health"
            base_context=ssl.create_default_context(cafile=str(base/"config"/"ca.pem"))
            try:
                urllib.request.urlopen(url,context=base_context,timeout=3).close()
                no_client_denied=False
            except (urllib.error.URLError, OSError, ssl.SSLError):
                no_client_denied=True
            ok("real mTLS relying service rejects missing client cert",no_client_denied)

            wrong_context=ssl.create_default_context(cafile=str(base/"config"/"ca.pem"))
            wrong_context.load_cert_chain(certfile=str(base/"config"/"server.pem"),
                                         keyfile=str(base/"config"/"server.key"))
            try:
                urllib.request.urlopen(url,context=wrong_context,timeout=3).close()
                wrong_client_denied=False
            except (urllib.error.URLError, OSError, ssl.SSLError):
                wrong_client_denied=True
            ok("real mTLS relying service rejects wrong-CA serverAuth cert",wrong_client_denied)

            valid_context=ssl.create_default_context(cafile=str(base/"config"/"ca.pem"))
            valid_context.load_cert_chain(certfile=str(base/"client.pem"),
                                          keyfile=str(base/"client.key"))
            with urllib.request.urlopen(url,context=valid_context,timeout=5) as resp:
                raw=resp.read(2048)
                result=resp.status==200 and raw==b'{"synthetic_mtls":true}'
            ok("real mTLS handshake accepts only OpenBao-issued clientAuth cert",result)
        finally:
            relying.shutdown()
            thread.join(timeout=5)
    # Screenshot the actual unprivileged provider UI, not a private product.
    ui_env={**os.environ,"PROVIDER_PREVIEW_URL":URL}
    subprocess.run(["node",str(Path(__file__).parent/"ui.mjs")],input=root_token,
                   text=True,check=True,env=ui_env,stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL,timeout=40)
    ok("real OpenBao login UI screenshot captured", (out/"openbao-real-login.png").exists())
    ok("real OpenBao authenticated UI screenshot captured", (out/"openbao-real-authenticated.png").exists())
    # Restart same file backend: availability drops until the *same* unseal key is supplied.
    stop_server()
    start_server(base)
    code, _ = req("GET", "sys/health")
    ok("sealed after restart", code==503, f"HTTP {code}")
    require("unseal restarted provider", req("POST", "sys/unseal", body={"key":unseal}))
    old = require("read durable PebbleDB KV after provider restart", req("GET", "test-kv/data/item", root_token))
    ok("PebbleDB backend preserved version2 across restart", old.get("data",{}).get("metadata",{}).get("version")==2)
    report["result"]="PASS"
except Exception as exc:
    report["result"]="FAIL"
    report["failure_class"]=type(exc).__name__
    report["failure_message"]=str(exc)[:180]  # never include token/provider bodies
finally:
    stop_server()
    base_dir.cleanup()
    report["cleanup"]="owned container and temporary data removed"
    (out/"openbao-report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"result":report["result"],"checks_passed":sum(c["result"]=="PASS" for c in checks),
                      "checks_total":len(checks),"synthetic_only":True,"private_product_tested":False,
                      "failure_class":report.get("failure_class")},indent=2))
    if report["result"]!="PASS":
        raise SystemExit(1)
