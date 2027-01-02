#!/usr/bin/env python3
"""Real TLS + PAM/NSS protected web workload on a disposable public Ubuntu runner.
Creates only random synthetic users; not a production server or private HLIB.
"""
import ctypes as c
import grp
import http.server
import json
import os
from pathlib import Path
import pwd
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request

P = c.CDLL("libpam.so.0")
L = c.CDLL("libc.so.6")
class Msg(c.Structure):
    _fields_=[("style",c.c_int),("msg",c.c_char_p)]
class Reply(c.Structure):
    _fields_=[("resp",c.c_void_p),("retcode",c.c_int)]
Callback=c.CFUNCTYPE(c.c_int,c.c_int,c.POINTER(c.POINTER(Msg)),c.POINTER(c.POINTER(Reply)),c.c_void_p)
class Conv(c.Structure):
    _fields_=[("func",Callback),("data",c.c_void_p)]
L.calloc.argtypes=[c.c_size_t,c.c_size_t];L.calloc.restype=c.c_void_p
L.strdup.argtypes=[c.c_char_p];L.strdup.restype=c.c_void_p
L.free.argtypes=[c.c_void_p]
P.pam_start.argtypes=[c.c_char_p,c.c_char_p,c.POINTER(Conv),c.POINTER(c.c_void_p)]
P.pam_authenticate.argtypes=[c.c_void_p,c.c_int]
P.pam_acct_mgmt.argtypes=[c.c_void_p,c.c_int]
P.pam_end.argtypes=[c.c_void_p,c.c_int]

def pam_ok(user, password):
    @Callback
    def conversation(n,messages,responses,ignored):
        if not 1<=n<=16: return 19
        mem=L.calloc(n,c.sizeof(Reply))
        if not mem: return 5
        entries=c.cast(mem,c.POINTER(Reply))
        for i in range(n):
            mode=messages[i].contents.style
            if mode in (1,2):
                entries[i].resp=L.strdup((password if mode==1 else user).encode())
                if entries[i].resp:continue
            elif mode in (3,4):continue
            for j in range(i+1):
                if entries[j].resp:L.free(entries[j].resp)
            L.free(mem)
            return 19
        responses[0]=entries
        return 0
    handle=c.c_void_p();conv=Conv(conversation,None)
    rc=P.pam_start(b"other",user.encode(),c.byref(conv),c.byref(handle))
    if rc:return False
    try:
        return P.pam_authenticate(handle,1)==0 and P.pam_acct_mgmt(handle,1)==0
    finally:
        P.pam_end(handle,rc)

report={"schema":"public.synthetic-host-pam-protected-web/v1","result":"INCOMPLETE",
        "real_os_auth":True,"private_product_tested":False,"synthetic_only":True,
        "persistent_session":False,"checks":[],"images":[]}
def check(name,condition,details=None):
    v={"name":name,"result":"PASS" if condition else "FAIL"}
    if details is not None:v["detail"]=details
    report["checks"].append(v)
    if not condition:raise RuntimeError("fixture assertion failed: "+name)

def execute(*args,input=None):
    return subprocess.run(args,input=input,text=True,capture_output=True,check=True)

testuser="pamauthweb"+secrets.token_hex(4)
testgroup="pamwebgrp"+secrets.token_hex(4)
password=secrets.token_urlsafe(32)
users=[];groups=[];server=None;thread=None
webroot=Path(__file__).parent/"web"
out=Path(__file__).parent/"results";out.mkdir(exist_ok=True)
temp=tempfile.TemporaryDirectory(prefix="hlib-real-pam-web-")
tmp=Path(temp.name)
try:
    if os.geteuid()!=0:raise RuntimeError("isolated synthetic fixture requires root")
    execute("groupadd",testgroup);groups.append(testgroup)
    execute("useradd","-M","-U","-s","/usr/sbin/nologin",testuser);users.append(testuser)
    execute("chpasswd",input=testuser+":"+password+"\n")
    execute("usermod","-aG",testgroup,testuser)
    allowed=(testuser,)
    check("synthetic local account and group provisioned",
          grp.getgrnam(testgroup).gr_gid in os.getgrouplist(testuser,pwd.getpwnam(testuser).pw_gid))
    check("real PAM authenticates test account",pam_ok(testuser,password))
    cert=tmp/"localhost.pem";key=tmp/"localhost.key"
    execute("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-keyout",str(key),"-out",str(cert),"-subj","/CN=localhost",
            "-addext","subjectAltName=IP:127.0.0.1,DNS:localhost")
    class Handler(http.server.BaseHTTPRequestHandler):
        server_version="HostPAMFixture/1"
        sys_version=""
        def log_message(self,*args):pass
        def base_headers(self, status, media="application/json"):
            self.send_response(status)
            self.send_header("Content-Type",media)
            self.send_header("Cache-Control","no-store")
            self.send_header("Pragma","no-cache")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Content-Security-Policy","default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'")
        def send_json(self,status,data):
            b=json.dumps(data,separators=(",",":")).encode()
            self.base_headers(status)
            self.send_header("Content-Length",str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        def do_GET(self):
            if self.path=="/healthz":
                self.send_json(200,{"schema":"host-auth-probe/health-v1","status":"alive","mode":"synthetic PAM"})
                return
            paths={"/":"index.html","/app.css":"app.css","/app.js":"app.js"}
            name=paths.get(self.path)
            if name is None:
                self.send_json(404,{"error":"not_found"})
                return
            b=(webroot/name).read_bytes()
            typ="text/html; charset=utf-8" if name.endswith(".html") else ("text/css; charset=utf-8" if name.endswith(".css") else "text/javascript; charset=utf-8")
            self.base_headers(200,typ)
            self.send_header("Content-Length",str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        def do_POST(self):
            if self.path not in ("/api/check","/api/protected"):
                self.send_json(404,{"error":"not_found"});return
            if self.headers.get("Content-Type")!="application/json":
                self.send_json(415,{"error":"invalid_media"});return
            try:
                size=int(self.headers.get("Content-Length","0"))
                if size<1 or size>4096:raise ValueError()
                body=json.loads(self.rfile.read(size))
                if type(body)!=dict or set(body)!={"username","password"}:raise ValueError()
                username=body["username"];passwd=body["password"]
                if not isinstance(username,str) or not isinstance(passwd,str) or len(username)>64 or len(passwd)>256:raise ValueError()
            except (ValueError,TypeError,UnicodeDecodeError,json.JSONDecodeError):
                self.send_json(400,{"error":"invalid_request"});return
            # No generic administrative/root accounts. The explicit synthetic
            # subject must also retain its required native NSS group.
            valid=False
            if username==testuser:
                try:
                    p=pwd.getpwnam(username)
                    valid=grp.getgrnam(testgroup).gr_gid in os.getgrouplist(username,p.pw_gid) and pam_ok(username,passwd)
                except KeyError:valid=False
            if not valid:
                self.send_json(401,{"schema":"host-auth-probe/denied-v1","allowed":False})
                return
            if self.path=="/api/check":
                self.send_json(200,{"schema":"host-auth-probe/check-v1","allowed":True,
                                    "username":testuser,"session_created":False})
            else:
                self.send_json(200,{"schema":"host-auth-probe/protected-v1","access":"allowed",
                                    "username":testuser,"session_created":False})
    server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
    port=server.server_address[1]
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.minimum_version=ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(str(cert),str(key))
    server.socket=tls.wrap_socket(server.socket,server_side=True)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    base=f"https://127.0.0.1:{port}"
    trust=ssl.create_default_context(cafile=str(cert))
    def request(path,username,passwd,context=trust):
        b=json.dumps({"username":username,"password":passwd}).encode()
        req=urllib.request.Request(base+path,method="POST",data=b,headers={"Content-Type":"application/json"})
        try:
            with urllib.request.urlopen(req,context=context,timeout=7) as res:
                return res.status,json.loads(res.read())
        except urllib.error.HTTPError as e:
            e.read()
            return e.code,{}
    # Verify actual TLS is mandatory; no cleartext bypass.
    with urllib.request.urlopen(base+"/healthz",context=trust,timeout=5) as response:
        check("real loopback HTTPS health endpoint",response.status==200)
    try:
        urllib.request.urlopen(base+"/healthz",timeout=4).close()
        check("untrusted synthetic HTTPS certificate refused",False)
    except urllib.error.URLError:
        check("untrusted synthetic HTTPS certificate refused",True)
    status,_=request("/api/check",testuser,password)
    check("API PAM login accepts valid native credentials",status==200)
    status,_=request("/api/protected",testuser,password)
    check("protected workload requires and accepts fresh PAM verification",status==200)
    status,_=request("/api/protected",testuser,"wrong-password")
    check("protected workload refuses wrong credentials",status==401)
    status,_=request("/api/protected","root",password)
    check("fixture refuses system account",status==401)
    # Real browser testing: temporary synthetic credential passes via stdin
    # only, not argv/env/file or logs. No persistent session/cookie.
    payload=json.dumps({"url":base,"user":testuser,"password":password})
    subprocess.run(["node",str(Path(__file__).parent/"web-browser.mjs")],input=payload,text=True,
                   capture_output=True,check=True,timeout=50)
    br=json.loads((out/"browser-report.json").read_text())
    check("real Chromium login and protected UI",br.get("result")=="PASS" and br.get("cases",0)>=6)
    report["images"]=br.get("images",[])
    # Distinguish group eligibility from PAM password account state.
    execute("gpasswd","-d",testuser,testgroup)
    status,_=request("/api/protected",testuser,password)
    check("current native group revocation denies protected workload",status==401)
    execute("usermod","-aG",testgroup,testuser)
    status,_=request("/api/protected",testuser,password)
    check("restored eligible native group admits again",status==200)
    execute("usermod","-L",testuser)
    status,_=request("/api/protected",testuser,password)
    check("locked native password refuses protected workload",status==401)
    execute("usermod","-U",testuser)
    execute("usermod","-e","1970-01-02",testuser)
    status,_=request("/api/protected",testuser,password)
    check("expired native account refuses protected workload",status==401)
    execute("usermod","-e","",testuser)
    execute("userdel",testuser);users.remove(testuser)
    status,_=request("/api/protected",testuser,password)
    check("deleted native account refuses protected workload",status==401)
    report["result"]="PASS"
except Exception as e:
    report["result"]="FAIL"
    report["failure_class"]=type(e).__name__
    report["failure_message"]=str(e)[:150] if not isinstance(e,subprocess.CalledProcessError) else "child command failed"
finally:
    if server:
        server.shutdown();server.server_close()
    if thread:thread.join(timeout=5)
    for user in users:
        subprocess.run(["userdel",user],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for name in groups:
        subprocess.run(["groupdel",name],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:pwd.getpwnam(testuser);gone=False
    except KeyError:gone=True
    try:grp.getgrnam(testgroup);groupgone=False
    except KeyError:groupgone=True
    report["cleanup"]="PASS" if gone and groupgone else "FAIL"
    temp.cleanup()
    (out/"protected-web-report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"result":report["result"],"checks":len(report["checks"]),
                      "images":len(report["images"]),"cleanup":report["cleanup"],
                      "real_os_auth":True,"private_product_tested":False}))
    if report["result"]!="PASS" or report["cleanup"]!="PASS":raise SystemExit(1)
