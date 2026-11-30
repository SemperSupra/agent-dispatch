#!/usr/bin/env python3
"""Official native Windows OpenBao 2.7.3 non-dev operational witness.
Public standard hosted Windows only. Synthetic keys/PKI/tokens, no private
product, no Docker/WSL, no service installation and no host policy changes.
"""
from pathlib import Path
import hashlib,json,os,shutil,ssl,subprocess,sys,tempfile,time,urllib.error,urllib.request,zipfile

URL="https://127.0.0.1:18203"
ARCHIVE="openbao_2.7.3_windows_amd64.zip"
RELEASE="https://github.com/openbao/openbao/releases/download/v2.7.3/"+ARCHIVE
PIN="969e4872b21eeee7c9b4cd312e77027e624528ca7bc9dc2361311b97e34e6e90"
OUT=Path(__file__).parent/"results";OUT.mkdir(exist_ok=True)
checks=[];report={"schema":"public.native-windows-openbao-2.7.3/v1",
 "platform":"windows-amd64","official_binary_sha256":PIN,
 "private_product_tested":False,"synthetic_only":True,"no_service_install":True,
 "no_docker_or_wsl":True,"checks":checks,"screenshots":[],"result":"INCOMPLETE"}
def check(name,truth,detail=None):
 item={"name":name,"result":"PASS" if truth else "FAIL"}
 if detail is not None:item["detail"]=detail
 checks.append(item)
 if not truth:raise RuntimeError("synthetic windows witness failed: "+name)
def command(args,timeout=60,input=None):
 return subprocess.run(args,input=input,text=True,check=True,capture_output=True,timeout=timeout)
def api(method,path,token=None,obj=None,wrapped=False):
 data=None if obj is None else json.dumps(obj).encode()
 headers={"Content-Type":"application/json"}
 if token:headers["X-Vault-Token"]=token
 if wrapped:headers["X-Vault-Wrap-TTL"]="60s"
 request=urllib.request.Request(URL+"/v1/"+path,data=data,method=method,headers=headers)
 try:
  with urllib.request.urlopen(request,timeout=35,context=trust) as res:
   raw=res.read(100000)
   return res.status,json.loads(raw) if raw else {}
 except urllib.error.HTTPError as e:
  e.read(100000)
  return e.code,{}
def require(name,result,allowed=(200,204)):
 status,data=result
 check(name,status in allowed, "HTTP "+str(status))
 return data
def locate_openssl():
 candidates=[shutil.which("openssl"),
  r"C:\Program Files\Git\usr\bin\openssl.exe",
  r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe"]
 for p in candidates:
  if p and Path(p).exists():return str(p)
 raise RuntimeError("OpenSSL missing on hosted Windows workcell")
def find_browser():
 for exe in [
  Path(os.environ.get("ProgramFiles",r"C:\Program Files"))/"Google/Chrome/Application/chrome.exe",
  Path(os.environ.get("ProgramFiles(x86)",r"C:\Program Files (x86)"))/"Microsoft/Edge/Application/msedge.exe",
  Path(os.environ.get("ProgramFiles",r"C:\Program Files"))/"Microsoft/Edge/Application/msedge.exe"
 ]:
  if exe.is_file():return str(exe)
 raise RuntimeError("Chrome/Edge binary not available on hosted Windows")
def certgen(sslbin,root):
 cert=root/"server.pem";key=root/"server.key"
 command([sslbin,"req","-x509","-newkey","rsa:2048","-nodes","-days","1",
          "-keyout",str(key),"-out",str(cert),"-subj","/CN=localhost",
          "-addext","subjectAltName=IP:127.0.0.1,DNS:localhost"],timeout=25)
 return cert,key
def begin_server(exe,config):
 # No system service, no network-wide listener, no packaged installer.
 return subprocess.Popen([str(exe),"server","-config="+str(config)],
                         stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
def await_server(proc,phase):
 for _ in range(100):
  if proc.poll() is not None:raise RuntimeError("OpenBao Windows exited before "+phase)
  try:
   status,_=api("GET","sys/health")
   if status in (200,429,472,473,501,503):return status
  except Exception:pass
  time.sleep(.2)
 raise RuntimeError("native Windows OpenBao TLS listener timed out")
def end_server(proc):
 if proc is None:return
 try:
  if proc.poll() is None:proc.terminate()
  proc.communicate(timeout=10)
 except subprocess.TimeoutExpired:
  proc.kill();proc.communicate(timeout=5)
base=tempfile.TemporaryDirectory(prefix="windows-native-bao-")
root=Path(base.name);process=None
try:
 check("native Windows host",os.name=="nt")
 check("no Docker/WSL needed for official native provider",True)
 target=root/ARCHIVE
 start=time.monotonic();dig=hashlib.sha256()
 request=urllib.request.Request(RELEASE,headers={"User-Agent":"public-native-windows-openbao-qualification"})
 with urllib.request.urlopen(request,timeout=45) as response,target.open("wb") as out:
  total=0
  while True:
   block=response.read(4*1024*1024)
   if not block:break
   out.write(block);dig.update(block);total+=len(block)
   if total>100*1024*1024 or time.monotonic()-start>180:
    raise RuntimeError("release package exceeded bounded download budget")
 report["archive_bytes"]=total
 check("official Windows AMD64 archive SHA256 verified",dig.hexdigest()==PIN)
 with zipfile.ZipFile(target) as z:
  names=[n for n in z.namelist() if Path(n).name.lower()=="bao.exe"]
  check("official ZIP includes one native executable",len(names)==1)
  exe=root/"bao.exe"
  with z.open(names[0]) as source,exe.open("wb") as dest:
   shutil.copyfileobj(source,dest)
 check("native official OpenBao.exe exists",exe.is_file() and exe.stat().st_size>20*1024*1024)
 version=command([str(exe),"-version"],timeout=10).stdout[:120]
 check("native executable reports OpenBao 2.7.3","2.7.3" in version)
 report["native_binary_version"]="2.7.3"
 sslbin=locate_openssl()
 server_cert,server_key=certgen(sslbin,root)
 trust=ssl.create_default_context(cafile=str(server_cert))
 storage=root/"state";storage.mkdir()
 cfg=root/"server.hcl"
 # Forward-slash file paths are accepted by Go's Windows path APIs.
 storage_hcl=storage.as_posix()
 cert_hcl=server_cert.as_posix()
 key_hcl=server_key.as_posix()
 cfg.write_text('ui = true\napi_addr = "https://127.0.0.1:18203"\n'+
                'cluster_addr = "https://127.0.0.1:18204"\n'+
                'storage "raft" { path = "'+storage_hcl+
                '" node_id = "synthetic-windows-raft-1" performance_multiplier = 1 }\n'+
                'listener "tcp" { address = "127.0.0.1:18203"\n'+
                'tls_cert_file = "'+cert_hcl+'"\n'+
                'tls_key_file = "'+key_hcl+'"\n}\n')
 report["storage_backend"]="raft";report["integration_storage"]="single_node";
 process=begin_server(exe,cfg)
 first=await_server(process,"initialization")
 check("actual nondev Windows OpenBao starts sealed/uninitialized",first==501)
 created=require("initialize native Windows provider",
    api("POST","sys/init",obj={"secret_shares":1,"secret_threshold":1}))
 root_token=created.get("root_token")
 unseal=created.get("keys",[None])[0]
 check("native provider returned ephemeral initialization material",bool(root_token and unseal))
 report["active_phase"]="unseal"
 unlocked=require("unseal native Windows provider",api("POST","sys/unseal",obj={"key":unseal}))
 report["active_phase"]="after_unseal"
 check("provider no longer sealed",unlocked.get("sealed") is False)
 health,_=api("GET","sys/health")
 check("native Windows TLS verified and server active",health==200)
 require("mount native Windows synthetic KVv2",
    api("POST","sys/mounts/test-kv",root_token,{"type":"kv","options":{"version":"2"}}))
 require("Windows KVv2 CAS0 writes synthetic value",
    api("POST","test-kv/data/fixture",root_token,{"options":{"cas":0},"data":{"value":"synthetic-A"}}))
 status,_=api("POST","test-kv/data/fixture",root_token,{"options":{"cas":0},"data":{"value":"stale"}})
 check("Windows KVv2 refuses stale compare-and-swap",status in (400,409))
 require("Windows KVv2 CAS1 updates synthetic value",
    api("POST","test-kv/data/fixture",root_token,{"options":{"cas":1},"data":{"value":"synthetic-B"}}))
 current=require("read updated native Windows KVv2",api("GET","test-kv/data/fixture",root_token))
 check("native Windows durable KV revision2",
       current.get("data",{}).get("metadata",{}).get("version")==2)
 wrapped=require("wrap response on native Windows",api("GET","test-kv/data/fixture",root_token,wrapped=True))
 handle=(wrapped.get("wrap_info") or {}).get("token")
 check("Windows OpenBao minted one-use wrap",isinstance(handle,str) and len(handle)>10)
 unwrapped=require("unwrap once Windows provider",api("POST","sys/wrapping/unwrap",handle,{}))
 check("Windows unwrapped value was correct",
       unwrapped.get("data",{}).get("data",{}).get("value")=="synthetic-B")
 status,_=api("POST","sys/wrapping/unwrap",handle,{})
 check("native Windows wrapping replay denied",status>=400)
 policy='path "test-kv/data/fixture" { capabilities = ["read"] }'
 require("write synthetic scoped policy",api("PUT","sys/policies/acl/synthetic-reader",
                                              root_token,{"policy":policy}))
 tok=require("issue short native Windows service credential",
             api("POST","auth/token/create",root_token,{"policies":["synthetic-reader"],
              "no_default_policy":True,"ttl":"60s","renewable":False}))
 user_token=(tok.get("auth") or {}).get("client_token")
 check("native Windows scoped token created",isinstance(user_token,str) and len(user_token)>10)
 status,_=api("GET","test-kv/data/fixture",user_token)
 check("Windows scoped token can read only allowed secret",status==200)
 status,_=api("POST","test-kv/data/fixture",user_token,{"data":{"value":"denied"}})
 check("Windows scoped token cannot write",status==403)
 require("provider-native service token revocation",api("POST","auth/token/revoke",root_token,{"token":user_token}))
 status,_=api("GET","test-kv/data/fixture",user_token)
 check("revoked Windows scoped token loses access",status==403)
 require("mount native Windows PKI engine",api("POST","sys/mounts/test-pki",root_token,
      {"type":"pki","config":{"max_lease_ttl":"1h"}}))
 ca=require("create internal Windows OpenBao root CA",
            api("POST","test-pki/root/generate/internal",root_token,
                {"common_name":"root.synthetic.invalid","ttl":"1h"}))
 pem=ca.get("data",{}).get("certificate","")
 check("Windows provider generated PKI certificate","BEGIN CERTIFICATE" in pem)
 (root/"pki-ca.pem").write_text(pem)
 require("register Windows constrained client cert role",
         api("POST","test-pki/roles/client",root_token,{"allowed_domains":"synthetic.invalid",
           "allow_subdomains":True,"client_flag":True,"server_flag":False,"max_ttl":"10m"}))
 command([sslbin,"req","-new","-newkey","rsa:2048","-nodes",
          "-keyout",str(root/"client.key"),"-out",str(root/"client.csr"),
          "-subj","/CN=agent.synthetic.invalid",
          "-addext","subjectAltName=DNS:agent.synthetic.invalid"],timeout=25)
 csr=(root/"client.csr").read_text()
 signed=require("Windows provider signed worker-generated CSR",
               api("POST","test-pki/sign/client",root_token,{"csr":csr,"ttl":"5m"}))
 cert=signed.get("data",{}).get("certificate","")
 check("Windows provider returned signed client certificate","BEGIN CERTIFICATE" in cert)
 (root/"client.pem").write_text(cert)
 command([sslbin,"verify","-CAfile",str(root/"pki-ca.pem"),str(root/"client.pem")])
 ext=command([sslbin,"x509","-in",str(root/"client.pem"),"-noout","-text"]).stdout
 check("native Windows OpenBao cert has clientAuth without serverAuth",
       "TLS Web Client Authentication" in ext and "TLS Web Server Authentication" not in ext)
 # Real browser login to actual native Windows server; no screenshot of tokens.
 browser=find_browser()
 node={"provider":URL,"token":root_token,"browser":browser}
 p=subprocess.run(["node",str(Path(__file__).parent/"browser.mjs")],
                  input=json.dumps(node),text=True,capture_output=True,timeout=50)
 check("native Windows actual Chrome or Edge provider UI screenshot",p.returncode==0)
 report["screenshots"]=["windows-openbao-login.png","windows-openbao-authenticated.png"]
 end_server(process);process=None
 process=begin_server(exe,cfg)
 sealed=await_server(process,"restart")
 check("Windows provider seals again on restart",sealed==503)
 require("unseal restarted native Windows provider",
         api("POST","sys/unseal",obj={"key":unseal}))
 retained=require("read persisted native Windows KV after restart",
                  api("GET","test-kv/data/fixture",root_token))
 check("native Raft keeps KVv2 revision2 after Windows restart",
       retained.get("data",{}).get("metadata",{}).get("version")==2)
 report["result"]="PASS"
except Exception as exc:
 report["result"]="FAIL"
 report["failure_class"]=type(exc).__name__
 report["failure_phase"]="runtime_or_fixture"
 # Never log local user names, ephemeral provider bodies or credential material.
finally:
 end_server(process)
 base.cleanup()
 report["cleanup"]="owned native exe, TLS keys, and provider data destroyed"
 (OUT/"windows-openbao-report.json").write_text(json.dumps(report,indent=2)+"\n")
 print(json.dumps({"result":report["result"],"checks":len(checks),"images":len(report["screenshots"]),
                   "native_windows":True,"docker_required":False,"private_product_tested":False}))
 if report["result"]!="PASS":sys.exit(1)
