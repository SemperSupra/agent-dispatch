"""Public-only verified HTTPS browser workcell with a real PAM-to-OpenBao
issuance callback. It never projects provider tokens or passwords to the UI.
"""
from pathlib import Path
import http.server
import json
import ssl
import subprocess
import threading
import urllib.request
import os
import re

ROOT=Path(__file__).parent
class Workcell:
 def __init__(self,issue):
  self.issue=issue
  self.lock=threading.Lock()
  self.effects=0
  self.browser_result=None
 def start(self,cert,key):
  owner=self
  class Handler(http.server.BaseHTTPRequestHandler):
   server_version="SyntheticIssuer/1"
   sys_version=""
   def log_message(self,*args):pass
   def send_headers(self,status,media="application/json",size=0):
    self.send_response(status)
    self.send_header("Content-Type",media)
    self.send_header("Content-Length",str(size))
    self.send_header("Cache-Control","no-store")
    self.send_header("Pragma","no-cache")
    self.send_header("X-Content-Type-Options","nosniff")
    self.send_header("Referrer-Policy","no-referrer")
    self.send_header("X-Frame-Options","DENY")
    self.send_header("Content-Security-Policy",
      "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'")
    self.end_headers()
   def send_json(self,status,obj):
    raw=json.dumps(obj,separators=(",",":")).encode()
    self.send_headers(status,size=len(raw))
    self.wfile.write(raw)
   def do_GET(self):
    files={"/":"issuer.html","/issuer.css":"issuer.css","/issuer.js":"issuer.js"}
    if self.path=="/healthz":
     self.send_json(200,{"schema":"public.host-pam-bao.health/v1","live":True})
     return
    file=files.get(self.path)
    if file is None:self.send_json(404,{"error":"not_found"});return
    body=(ROOT/file).read_bytes()
    media="text/html; charset=utf-8" if file.endswith(".html") else (
      "text/css; charset=utf-8" if file.endswith(".css") else "text/javascript; charset=utf-8")
    self.send_headers(200,media,len(body))
    self.wfile.write(body)
   def do_POST(self):
    if self.path!="/api/issue":self.send_json(404,{"error":"not_found"});return
    if self.headers.get("Content-Type")!="application/json":
     self.send_json(415,{"error":"application_json_required"});return
    try:
     n=int(self.headers.get("Content-Length","0"))
     if n<1 or n>4096:raise ValueError()
     obj=json.loads(self.rfile.read(n))
     if type(obj)!=dict or set(obj)!={"user","password","idempotency_key"}:raise ValueError()
     user,pw,key=obj["user"],obj["password"],obj["idempotency_key"]
     if not (isinstance(user,str) and isinstance(pw,str) and isinstance(key,str)
             and 8<=len(pw)<=256 and len(user)<=64 and re.fullmatch(r"[a-f0-9-]{36}",key)):
      raise ValueError()
    except (ValueError,UnicodeDecodeError,TypeError,json.JSONDecodeError):
     self.send_json(400,{"error":"invalid_request"});return
    # Trusted fixture callback is exactly one fresh PAM/NSS check and an
    # upstream scoped provider issuance. Serialized to avoid duplicate effects.
    try:
     with owner.lock:
      result=owner.issue(user,pw,key)
      if result.get("state")=="issued":owner.effects+=1
    except Exception:
     self.send_json(503,{"error":"issuer_unavailable"});return
    if result.get("state")=="denied":
     self.send_json(403,{"error":"native_authority_denied"});return
    if result.get("state")!="issued":
     self.send_json(409,{"error":"existing_receipt_reconciled"});return
    # Deliberately do not send the one-use wrapping handle to this UI.
    self.send_json(200,{"schema":"public.host-pam-bao.issue/v1","state":"issued",
         "receipt_id":result.get("receipt_id"),"credential_delivered":False,
         "provider_profile":"synthetic-read","expires_seconds":60,
         "session_created":False})
  self.http=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
  context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
  context.minimum_version=ssl.TLSVersion.TLSv1_2
  context.load_cert_chain(str(cert),str(key))
  self.http.socket=context.wrap_socket(self.http.socket,server_side=True)
  self.url="https://127.0.0.1:"+str(self.http.server_address[1])
  self.thread=threading.Thread(target=self.http.serve_forever,daemon=True)
  self.thread.start()
 def exercise(self,ca,user,password,out):
  context=ssl.create_default_context(cafile=str(ca))
  with urllib.request.urlopen(self.url+"/healthz",context=context,timeout=5) as r:
   if r.status!=200:raise RuntimeError("synthetic issuer HTTPS health unavailable")
  payload=json.dumps({"url":self.url,"user":user,"password":password})
  p=subprocess.run(["node",str(ROOT/"issuer-browser.mjs")],input=payload,
                   text=True,capture_output=True,timeout=55)
  if p.returncode!=0:
   raise RuntimeError("actual synthetic issuer Chrome tests failed")
  self.browser_result=json.loads((out/"issuer-browser-report.json").read_text())
  return self.browser_result
 def close(self):
  if hasattr(self,"http"):
   self.http.shutdown();self.http.server_close()
   self.thread.join(timeout=5)
