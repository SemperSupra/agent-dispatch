#!/usr/bin/env python3
"""Public synthetic OpenBao non-dev operational witness; never use for live secrets."""
from __future__ import annotations
import hashlib
import secrets
from issuer_web import Workcell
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

host_users=[]
host_groups=[]
def sudo(*args,input=None):
    return subprocess.run(["sudo","-n",*args],input=input,text=True,
                          check=True,capture_output=True,timeout=25)
def host_oracle(user,password,group):
    data=json.dumps({"user":user,"password":password,"group":group})
    p=subprocess.run(["sudo","-n","python3","-B",str(Path(__file__).parent/"hostpam.py")],
                     input=data,text=True,capture_output=True,check=True,timeout=20)
    return json.loads(p.stdout)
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

    # Real OS-host authority -> real scoped provider credential in ONE run.
    # This is an independent synthetic integration, not private HLIB code.
    name_suffix=secrets.token_hex(4)
    host_user="hlibpub"+name_suffix
    host_group="hlibgrp"+name_suffix
    host_password=secrets.token_urlsafe(32)
    other_password=secrets.token_urlsafe(32)
    sudo("groupadd",host_group)
    host_groups.append(host_group)
    sudo("useradd","-M","-U","-s","/usr/sbin/nologin",host_user)
    host_users.append(host_user)
    sudo("chpasswd",input=host_user+":"+host_password+"\n")
    sudo("usermod","-aG",host_group,host_user)
    valid_host=host_oracle(host_user,host_password,host_group)
    ok("real PAM and NSS accepts synthetic host owner+required group",
       valid_host.get("allowed") is True and valid_host.get("group") is True)
    bad_host=host_oracle(host_user,other_password,host_group)
    ok("wrong host password cannot gain credential issuance authority",
       bad_host.get("allowed") is False and bad_host.get("pam_auth")!=0)
    # Denied requests never reach OpenBao's token-create endpoint.
    issued_effects=0
    def issue_after_fresh_host_verification(subject,password,key):
        nonlocal_scope=host_oracle(subject,password,host_group)
        if nonlocal_scope.get("allowed") is not True:
            return {"state":"denied"}
        # One command identity in a synthetic runtime. This state is NOT
        # crash-durable; the private product's bbolt core owns that property.
        if key in issued_by_key:
            return {"state":"replayed","receipt_id":issued_by_key[key]}
        answer=require("fresh authorized PAM user issues wrapped OpenBao token",
            req("POST","auth/token/create",root_token,
               {"policies":["synthetic-read"],"no_default_policy":True,"ttl":"60s","renewable":False},
               wrapped=True))
        handle=(answer.get("wrap_info") or {}).get("token")
        if not isinstance(handle,str) or len(handle)<10:
            raise RuntimeError("wrapped issuance handle absent")
        issued_by_key[key]=hashlib.sha256(key.encode()).hexdigest()[:18]
        result={"state":"issued","receipt_id":issued_by_key[key],"wrapped_handle":handle}
        return result
    issued_by_key={}
    # Invalid host authentication fails before any provider effect.
    denied=issue_after_fresh_host_verification(host_user,other_password,"same-key")
    ok("provider issue denied with wrong native password before effect",
       denied.get("state")=="denied" and len(issued_by_key)==0)
    minted=issue_after_fresh_host_verification(host_user,host_password,"one-shot")
    issued_effects+=1
    ok("one scoped OpenBao token minted only after valid native PAM identity",
       minted.get("state")=="issued" and minted.get("receipt_id")==hashlib.sha256(b"one-shot").hexdigest()[:18])
    repeated=issue_after_fresh_host_verification(host_user,host_password,"one-shot")
    ok("idempotent synthetic command replay does not mint another provider token",
       repeated.get("state")=="replayed" and issued_effects==1 and "wrapped_handle" not in repeated)
    handle=minted["wrapped_handle"]
    unwrapped_issued=require("authorized subject unwraps one-use token",
        req("POST","sys/wrapping/unwrap",handle,{}))
    issued_token=(unwrapped_issued.get("auth") or {}).get("client_token")
    ok("host-backed credential is a real scoped provider token",
       isinstance(issued_token,str) and len(issued_token)>10)
    code,_=req("GET","test-kv/data/item",issued_token)
    ok("host-backed token reads exact allowed provider path",code==200)
    code,_=req("POST","test-kv/data/item",issued_token,{"data":{"sample":"blocked"}})
    ok("host-backed token lacks provider write authority",code==403)
    code,_=req("POST","sys/wrapping/unwrap",handle,{})
    ok("host-backed wrapping handle cannot be replayed",code>=400)
    # Browser actually drives another native PAM-eligible token issuance
    # and renders only a nonsecret receipt after server-side provider effect.
    workcell=Workcell(issue_after_fresh_host_verification)
    workcell.start(base/"config"/"server.pem",base/"config"/"server.key")
    try:
        browser=workcell.exercise(base/"config"/"ca.pem",host_user,host_password,out)
        ok("real Chrome host identity to OpenBao credential issuance UI",
           browser.get("result")=="PASS" and len(browser.get("checks",[]))>=10)
        ok("real issuance browser captured five actual state screenshots",
           len(browser.get("images",[]))==5)
        ok("invalid browser password cannot mint another provider token",
           workcell.effects==1 and len(issued_by_key)==2)
        report["issuer_browser"]={
            "real_native_pam":True,"real_upstream_openbao_effect":True,
            "browser_result":browser.get("result"),"checks":len(browser.get("checks",[])),
            "images":list(browser.get("images",[])),
            "no_credential_handles_in_browser":True,
            "private_product_tested":False}
    finally:
        workcell.close()
    issued_effects=len(issued_by_key)
    sudo("gpasswd","-d",host_user,host_group)
    group_denial=host_oracle(host_user,host_password,host_group)
    ok("current NSS group removal denies new issuance",group_denial.get("allowed") is False)
    denied=issue_after_fresh_host_verification(host_user,host_password,"after-group-removal")
    ok("group revocation cannot create a new provider effect",denied.get("state")=="denied")
    code,_=req("GET","test-kv/data/item",issued_token)
    ok("existing upstream token survives local grant removal until provider revoke",code==200)
    sudo("usermod","-aG",host_group,host_user)
    sudo("usermod","-L",host_user)
    locked=host_oracle(host_user,host_password,host_group)
    ok("native password locking denies new bearer issuance",locked.get("allowed") is False)
    sudo("usermod","-U",host_user)
    sudo("usermod","-e","1970-01-02",host_user)
    expired=host_oracle(host_user,host_password,host_group)
    ok("native account expiry denies new bearer issuance",expired.get("allowed") is False)
    sudo("usermod","-e","",host_user)
    sudo("userdel",host_user)
    host_users.remove(host_user)
    deleted=host_oracle(host_user,host_password,host_group)
    ok("deleted host user cannot issue bearer token",deleted.get("allowed") is False)
    require("provider revokes previously minted scoped host-backed token",
            req("POST","auth/token/revoke",root_token,{"token":issued_token}))
    code,_=req("GET","test-kv/data/item",issued_token)
    ok("provider-native revocation denies previously issued bearer",code==403)
    report["host_to_provider"]={
        "real_native_pam":True,"nss_group_gate":True,"provider_effects_observed":issued_effects,
        "idempotency_scope":"single fixture process only; not crash durable",
        "delivery":"OpenBao one-use wrapping; no credential written to receipt",
        "secrets_in_report":False
    }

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
    for user in list(host_users):
        try:sudo("userdel",user)
        except Exception:pass
    for group in list(host_groups):
        try:sudo("groupdel",group)
        except Exception:pass
    stop_server()
    base_dir.cleanup()
    report["cleanup"]="owned container and temporary data removed"
    (out/"openbao-report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"result":report["result"],"checks_passed":sum(c["result"]=="PASS" for c in checks),
                      "checks_total":len(checks),"synthetic_only":True,"private_product_tested":False,
                      "failure_class":report.get("failure_class")},indent=2))
    if report["result"]!="PASS":
        raise SystemExit(1)
