#!/usr/bin/env python3
"""Disposable stock TrueNAS 25.10.8 synthetic host authentication HIL witness.

The only guest media is the official verified ISO and a new blank sparse virtual
disk. No host appliance, private product, user credential or guest Internet.
An installed stock system is booted behind QEMU user-mode network restrict=on;
only two host localhost-forwarded ports connect to guest HTTP/HTTPS. First
capture a genuine anonymous browser first-login page; then create exclusively
synthetic accounts and ephemeral in-RAM credentials using supported middleware.
No private product, production account, public credential, or persistent disk.
"""
from pathlib import Path
import fcntl,hashlib,json,os,shutil,socket,ssl,http.client,struct,subprocess,tempfile,time,urllib.request,zlib,binascii,re
from html.parser import HTMLParser
from urllib.parse import urlsplit

ISO_URL="https://download.truenas.com/TrueNAS-SCALE-Goldeye/25.10.8/TrueNAS-SCALE-25.10.8.iso"
PIN="af5c8cea73d6258429aa0cad4b1a30732bd85db36b1ce9ce14a55be8f419d7bc"
result_dir=Path(__file__).parent/"results"
result_dir.mkdir(exist_ok=True)
report={"schema":"public.stock-truenas25.10.8-synthetic-host-auth/v1","release":"25.10.8",
 "official_iso_sha256":PIN,"private_product_tested":False,
 "physical_appliance_touched":False,"guest_has_network":True,
 "used_default_system_changes":False,"screenshots":[],"checks":[],
 "result":"NOT_RUN","cleanup":"PENDING"}
def expect(name,passed,detail=None):
 item={"check":name,"status":"PASS" if passed else "FAIL"}
 if detail is not None:item["detail"]=detail
 report["checks"].append(item)
 if not passed:raise RuntimeError("fixture admission failed: "+name)

def random_loopback_port():
 # Only disposable runner localhost binds are admitted. The short gap between
 # releasing the reservation and QEMU binding is handled fail-closed by QEMU.
 with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
  sock.bind(("127.0.0.1",0))
  return sock.getsockname()[1]

def probe_http(port):
 # No authentication, POST, cookies or browser insecure-mode workarounds.
 result={"transport":"http","response":False}
 try:
  c=http.client.HTTPConnection("127.0.0.1",port,timeout=3)
  try:
   c.request("GET","/",headers={"Host":"truenas.local","Connection":"close"})
   res=c.getresponse()
   data=res.read(1024)
   result={"transport":"http","response":True,"status":res.status,
           "body_prefix_sha256":hashlib.sha256(data).hexdigest(),
           "content_type":str(res.getheader("Content-Type",""))[:48]}
  finally:c.close()
 except (OSError,TimeoutError,http.client.HTTPException) as e:
  result["error_class"]=type(e).__name__
 return result

def probe_tls(port):
 # TLS certificate readback only. The stock first-boot certificate is not a
 # trusted issuer, therefore NO credentials or API requests are transmitted.
 result={"transport":"tls","handshake":False,"credentials_sent":False}
 try:
  with socket.create_connection(("127.0.0.1",port),timeout=3) as tcp:
   context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
   context.check_hostname=False
   context.verify_mode=ssl.CERT_NONE  # inspect only, never authenticate
   with context.wrap_socket(tcp,server_hostname="truenas.local") as conn:
    raw=conn.getpeercert(binary_form=True)
    result={"transport":"tls","handshake":bool(raw),
            "cert_sha256":hashlib.sha256(raw or b"").hexdigest(),
            "protocol":conn.version(),"credentials_sent":False,
            "trust":"UNVERIFIED_BOOTSTRAP_ONLY"}
 except (OSError,TimeoutError,ssl.SSLError) as e:
  result["error_class"]=type(e).__name__
 return result

class PublicPageText(HTMLParser):
 def __init__(self):
  super().__init__()
  self.ignore=0;self.labels=[]
 def handle_starttag(self,tag,attrs):
  if tag in ("script","style","noscript"):self.ignore+=1
 def handle_endtag(self,tag):
  if tag in ("script","style","noscript"):self.ignore=max(0,self.ignore-1)
 def handle_data(self,data):
  if self.ignore:return
  value=" ".join(data.split())
  if 2<=len(value)<=96 and value[0].isalnum() and all(ch.isalnum() or ch.isspace() or ch in ".,:;!?()/\u0027\u0022-" for ch in value):
   if value not in self.labels:self.labels.append(value)

def capture_readonly_bootstrap_page(port):
 # Playwright uses the runner's pre-installed Chrome and the exact stock
 # guest loopback HTTPS forward. This is anonymous first-login UI only.
 # Self-signed boot cert is allowed for visual inspection; no credentials,
 # API calls, or real appliance networking are permitted.
 chrome=next((c for c in ("google-chrome","google-chrome-stable","chromium","chromium-browser")
              if shutil.which(c)),None)
 node=shutil.which("node")
 result={"browser_available":chrome is not None and node is not None,
         "submitted_credentials":False,
         "ssl_trust":"UNVERIFIED_BOOTSTRAP_UI_READ_ONLY",
         "screenshot_captured":False}
 if not chrome or not node:
  result["error_class"]="BrowserRuntimeUnavailable"
  return result
 with tempfile.TemporaryDirectory(prefix="hlib-public-playwright-") as tmp:
  metadata=Path(tmp)/"playwright-browser.json"
  image=result_dir/"truenas25.10.8-bootstrap-login-readonly.png"
  argv=[node,str(Path(__file__).with_name("browser_capture.cjs")),
        f"https://127.0.0.1:{port}/",str(image),str(metadata),shutil.which(chrome)]
  try:
   proc=subprocess.run(argv,capture_output=True,timeout=90)
   result["process_exit_code"]=proc.returncode
   result["stderr_sha256"]=hashlib.sha256(proc.stderr).hexdigest()
   if metadata.is_file():
    d=json.loads(metadata.read_text(encoding="utf-8"))
    result["page"]=d
    result["dom_observed"]=bool(d.get("rendered_body_present"))
    result["screenshot_captured"]=bool(d.get("browser_capture")) and image.is_file()
    if result["screenshot_captured"]:
     result["screenshot_sha256"]=hashlib.sha256(image.read_bytes()).hexdigest()
   else:
    result["error_class"]="NoVisualReceipt"
  except (OSError,ValueError,subprocess.TimeoutExpired) as e:
   result["error_class"]=type(e).__name__
 return result

def probe_https_anonymous(port):
 # Never send a credential or trust this bootstrap certificate as a PKI CA.
 # This is a one-shot read-only response and redirect classification.
 result={"response":False,"credentials_sent":False}
 try:
  ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
  ctx.check_hostname=False;ctx.verify_mode=ssl.CERT_NONE
  c=http.client.HTTPSConnection("127.0.0.1",port,timeout=5,context=ctx)
  try:
   c.request("GET","/",headers={"Host":"127.0.0.1","Connection":"close"})
   res=c.getresponse()
   location=res.getheader("Location","")
   redirect=urlsplit(location) if location else None
   result={"response":True,"status":res.status,
           "redirect_present":bool(location),
           "redirect_host_is_loopback":(redirect.hostname in ("127.0.0.1","localhost") if redirect else None),
           "redirect_absolute":bool(redirect and redirect.netloc),
           "content_type":str(res.getheader("Content-Type",""))[:50],
           "credentials_sent":False}
   res.read(256)
  finally:c.close()
 except (OSError,TimeoutError,ssl.SSLError,http.client.HTTPException) as exc:
  result["error_class"]=type(exc).__name__
 return result

def system(*a,timeout=150):
 return subprocess.run(list(a),capture_output=True,text=True,check=True,timeout=timeout)
def make_png(ppm:Path,png:Path):
 # QEMU screendump P6 PPM -> portable PNG without extra libraries.
 with ppm.open("rb") as f:
  magic=f.readline().strip()
  if magic!=b"P6":raise RuntimeError("QEMU did not write P6 screenshot")
  def next_noncomment():
   while True:
    line=f.readline()
    if not line:raise RuntimeError("truncated PPM header")
    if not line.startswith(b"#"):return line.strip()
  wh=next_noncomment().split()
  if len(wh)!=2:raise RuntimeError("unexpected PPM dimensions")
  w,h=map(int,wh);depth=int(next_noncomment())
  if not (320<=w<=4096 and 200<=h<=2160 and depth==255):
   raise RuntimeError("unexpected PPM bitmap header")
  raw=f.read(w*h*3)
  if len(raw)!=w*h*3:raise RuntimeError("truncated screenshot")
 def chunk(kind,content):
  b=kind+content
  return struct.pack(">I",len(content))+b+struct.pack(">I",binascii.crc32(b)&0xffffffff)
 scan=b"".join(b"\0"+raw[i*w*3:(i+1)*w*3] for i in range(h))
 png.write_bytes(b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",w,h,8,2,0,0,0))+
                 chunk(b"IDAT",zlib.compress(scan,6))+chunk(b"IEND",b""))
 # Observed first failures on actual public runs 46264532258 and
 # 46265577431 isolate a blinking 8x2 text cursor at x296:304 on
 # auth-method UI and x304:312 on Legacy Boot UI (both y366:368).
 # Preserve full PNG SHA. Normalize ONLY this observed 16x2 region
 # and require the remaining 479968 RGB pixels to match the verified
 # stage-specific entire-screen reference digest before sending keys.
 stable=bytearray(raw)
 if (w,h)==(800,600):
  for y in range(366,368):
   lo=(y*w+296)*3;hi=(y*w+312)*3
   stable[lo:hi]=b"\0"*(hi-lo)
 # The installer-success screen observed at GHA 46266066297 has one
 # blinking 8x2 OK cursor at x384:392,y318:320. Preserve full PNG SHA
 # and compare all other raw RGB bytes before rebooting from disk.
 success_raw=bytearray(raw)
 if (w,h)==(800,600):
  for y in range(318,320):
   lo=(y*w+384)*3;hi=(y*w+392)*3
   success_raw[lo:hi]=b"\0"*(hi-lo)
 return {"width":w,"height":h,"sha256":hashlib.sha256(png.read_bytes()).hexdigest(),
         "cursor_masked_rgb_sha256":hashlib.sha256(stable).hexdigest(),
         "success_screen_masked_rgb_sha256":hashlib.sha256(success_raw).hexdigest()}
def hmp(mon:Path,command:str,deadline=20):
 # HMP prints one command prompt on connection and a second prompt after
 # execution. Do not mistake the greeting prompt for the command's reply.
 def receive_prompt(sock,limit):
  payload=bytearray()
  until=time.monotonic()+limit
  while time.monotonic()<until and len(payload)<16384:
   try:
    data=sock.recv(2048)
    if not data:break
    payload.extend(data)
    if b"(qemu)" in payload[-256:]:return bytes(payload)
   except socket.timeout:continue
  return bytes(payload)
 with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as sock:
  sock.settimeout(1)
  sock.connect(str(mon))
  greeting=receive_prompt(sock,deadline/2)
  if b"(qemu)" not in greeting:raise RuntimeError("QEMU HMP greeting unavailable")
  sock.sendall((command+"\n").encode())
  reply=receive_prompt(sock,deadline/2)
  if b"(qemu)" not in reply:raise RuntimeError("QEMU HMP command response timed out")
  return reply.decode("utf-8","replace")
work=None
guest=None
try:
 expect("standard hosted sudo/root context",os.geteuid()==0)
 fd=os.open("/dev/kvm",os.O_RDWR|os.O_CLOEXEC)
 try:version=fcntl.ioctl(fd,0xAE00,0)
 finally:os.close(fd)
 expect("KVM API usable",version==12,"API "+str(version))
 available=int(next(line.split()[1] for line in Path("/proc/meminfo").read_text().splitlines()
   if line.startswith("MemAvailable:")))*1024
 expect("enough current memory for 8GiB guest",available>=10*1024**3)
 disk=shutil.disk_usage("/").free
 expect("enough disposable disk before ISO",disk>=8*1024**3)
 expect("QEMU system and qcow2 tooling installed",
        bool(shutil.which("qemu-system-x86_64") and shutil.which("qemu-img")))
 work=Path(tempfile.mkdtemp(prefix="stock-truenas25-"))
 iso=work/"truenas-25.10.8.iso"
 started=time.monotonic()
 digest=hashlib.sha256()
 with urllib.request.urlopen(ISO_URL,timeout=50) as response,iso.open("wb") as out:
  expect("official ISO download response",response.status==200)
  total=0
  while True:
   block=response.read(1024*1024*4)
   if not block:break
   out.write(block);digest.update(block);total+=len(block)
   if total>3*1024**3 or time.monotonic()-started>580:
    raise RuntimeError("ISO transfer exceeds bounded size/time")
 report["iso_size_bytes"]=total
 report["iso_download_seconds"]=round(time.monotonic()-started,2)
 expect("complete official ISO cryptographic verification",digest.hexdigest()==PIN)
 diskimage=work/"empty-boot.qcow2"
 system("qemu-img","create","-f","qcow2",str(diskimage),"32G",timeout=30)
 report["boot_volume"]="fresh blank 32GiB virtual disk";report["auto_install_completed"]=False;report["clean_install_confirmed"]=False;report["real_host_touched"]=False
 monitor=work/"monitor.sock"
 serial=work/"guest-serial.log"
 argv=["qemu-system-x86_64","-machine","q35","-enable-kvm","-cpu","host",
       "-m","8192","-smp","2","-boot","d","-no-reboot",
       "-drive",f"file={diskimage},format=qcow2,if=virtio",
       "-cdrom",str(iso),"-display","none","-vga","std",
       "-monitor",f"unix:{monitor},server=on,wait=off",
       "-serial",f"file:{serial}","-net","none"]
 started=time.monotonic()
 guest=subprocess.Popen(argv,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
 waituntil=time.monotonic()+35
 while not monitor.exists() and time.monotonic()<waituntil:
  if guest.poll() is not None:raise RuntimeError("stock QEMU exited before monitor ready")
  time.sleep(.25)
 expect("stock QEMU machine and monitor start",monitor.exists())
 for index,duration in enumerate([20,35,20,30,8,8,12,10,24,24,30,30,45,45,45,45,45,45,45,45],1):
  time.sleep(duration)
  if guest.poll() is not None:
   report["guest_exit_before_capture"]=True
   break
  pp=work/("frame-%d.ppm"%index)
  reply=hmp(monitor,"screendump "+str(pp))
  if any(k in reply.lower() for k in ("error", "failed", "not found")):
   report["checks"].append({"check":"HMP screenshot %d"%index,"status":"FAIL",
                            "detail":"monitor reported screenshot command error"})
  for _ in range(30):
   if pp.exists() and pp.stat().st_size>1024:break
   time.sleep(.1)
  if pp.exists() and pp.stat().st_size>1024:
   name="truenas25.10.8-stock-disk-firstboot-%02d.png"%index
   meta=make_png(pp,result_dir/name)
   report["screenshots"].append({"name":name,"elapsed_seconds":round(time.monotonic()-started,1),**meta})
  else:
   report["checks"].append({"check":"screenshot %d"%index,"status":"FAIL","detail":"no QEMU framebuffer"})
  if index==2:
   # The immutable prior ISO boot witness visually established the initial
   # "Install/Upgrade" choice at the 50s screen. One reversible Enter key
   # advances the stock installer UI; no target disk is selected here.
   key_response=hmp(monitor,"sendkey ret")
   if "error" in key_response.lower() or "failed" in key_response.lower():
    raise RuntimeError("stock guest rejected Enter key event")
   report["installer_enter_sent_elapsed_seconds"]=round(time.monotonic()-started,1)
   report["installer_input"]="one Enter on initial Install/Upgrade menu"
   report["auto_install_completed"]=False
  if index==4:
   # This guest has one newly created sparse 32GiB VirtIO vda disk and no
   # passthrough host devices. Select ONLY this disposable boot target.
   response=hmp(monitor,"sendkey spc")
   if "error" in response.lower() or "failed" in response.lower():
    raise RuntimeError("stock virtual disk selection key refused")
   report["virtual_disk_selected"]="single new 32GiB vda qcow2"
   report["disk_selected_at_seconds"]=round(time.monotonic()-started,1)
  if index==5:
   # Advance to the TrueNAS clean-install warning, but DO NOT confirm it.
   response=hmp(monitor,"sendkey ret")
   if "error" in response.lower() or "failed" in response.lower():
    raise RuntimeError("stock disk selection confirmation key refused")
   report["warning_opened_at_seconds"]=round(time.monotonic()-started,1)
   report["clean_install_confirmed"]=False
  if index==6:
   # Prior actual stock screenshot confirmed the warning's highlighted Yes,
   # and only the newly allocated blank 32GiB qcow2 is attached. Enter may
   # advance to auth-method selection; do not enter credentials or install yet.
   answer=hmp(monitor,"sendkey ret")
   if "error" in answer.lower() or "failed" in answer.lower():
    raise RuntimeError("stock disposable install confirmation key rejected")
   report["clean_install_confirmed"]=True
   report["confirmed_disposable_disk"]="fresh run-owned 32GiB vda only"
   report["confirmed_at_elapsed_seconds"]=round(time.monotonic()-started,1)
   report["admin_credentials_entered"]=False
   report["os_install_completed"]=False
  if index==7:
   # Independent source reviewer visually inspected screenshot 07 from
   # GHA 46260349853. Stop if this auth-method screen differs in any byte.
   expect("exact previously verified authentication-method screenshot",
          report["screenshots"][6]["cursor_masked_rgb_sha256"]=="84855ae51970730e0227f7e6429e06d9864f0f433d3463ea8176b26a02f9ea2b")
   # Stock installer offers one nonsecret/no-password option:
   # "Configure using Web UI". Only advance to the next screen and capture.
   for command in ("sendkey down","sendkey ret"):
    reply=hmp(monitor,command)
    if any(k in reply.lower() for k in ("error","failed","not found")):
     raise RuntimeError("QEMU rejected bounded auth method keyboard action")
   report["requested_auth_method"]="Configure using Web UI"
   report["auth_choice_sent_at_seconds"]=round(time.monotonic()-started,1)
   report["os_install_completed"]=False
  if index==8:
   # Run46265010597 artifact #15311593125 was visually inspected.
   # It shows the stock "Legacy Boot" dialog with Yes highlighted and
   # No as the second action. QEMU is intentionally SeaBIOS (not UEFI),
   # and the single attached boot disk is the fresh run-owned qcow2.
   expect("exact observed Legacy Boot options before install",
          report["screenshots"][7]["cursor_masked_rgb_sha256"]=="7accef15e6822bd50e1c0367d172e96984bbf56f2470fe37b55a8a3c266663f0")
   for command in ("sendkey right","sendkey ret"):
    reply=hmp(monitor,command)
    if any(k in reply.lower() for k in ("error","failed","not found")):
     raise RuntimeError("QEMU rejected bounded Legacy Boot action")
   report["requested_legacy_boot_choice"]="No (SeaBIOS legacy boot workaround)"
   report["install_start_requested_at_seconds"]=round(time.monotonic()-started,1)
   report["os_install_completed"]=False
  if index==12:
   # The exact prior official screenshot says "Installation Succeeded"
   # on the owned empty-before-run vda disk. Never infer success merely
   # from a changed framebuffer; compare every pixel except its known
   # flashing terminal cursor at x384..391, y318..319.
   expect("exact verified stock installation-success screen",
          report["screenshots"][11]["success_screen_masked_rgb_sha256"] ==
          "b314d652db1adc93567beb2c36ec449e37b89c9cecfa50e3a0e651684f63d2c3")
   report["installer_reported_success"]=True
   report["installed_disk"]="fresh run-owned 32GiB qcow2"
   guest.terminate()
   try:
    guest.communicate(timeout=15)
   except subprocess.TimeoutExpired:
    guest.kill();guest.communicate(timeout=5)
   guest=None
   # Boot from the same installed disk but no installer media, host disk
   # passthrough, guest network, cloud credential or private HLIB source.
   iso.unlink()
   monitor=work/"firstboot-monitor.sock"
   bootserial=work/"firstboot-serial.log"
   http_port=random_loopback_port()
   https_port=random_loopback_port()
   if http_port==https_port: raise RuntimeError("loopback port collision")
   report["network"]={"mode":"QEMU_slirp_restrict_on","host_bind":"127.0.0.1",
                        "guest_egress_allowed":False,"ports":[80,443],
                        "credential_testing":False,"http":{},"tls":{}}
   bootargv=["qemu-system-x86_64","-machine","q35","-enable-kvm",
              "-cpu","host","-m","8192","-smp","2","-boot","c",
              "-drive",f"file={diskimage},format=qcow2,if=virtio",
              "-display","none","-vga","std",
              "-monitor",f"unix:{monitor},server=on,wait=off",
              "-serial",f"file:{bootserial}",
              "-netdev",f"user,id=isolated,ipv4=on,ipv6=off,restrict=on,hostfwd=tcp:127.0.0.1:{http_port}-:80,hostfwd=tcp:127.0.0.1:{https_port}-:443",
              "-device","virtio-net-pci,netdev=isolated"]
   guest=subprocess.Popen(bootargv,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
   until=time.monotonic()+35
   while not monitor.exists() and time.monotonic()<until:
    if guest.poll() is not None:
     raise RuntimeError("installed-disk QEMU exited before monitor ready")
    time.sleep(.25)
   expect("new QEMU started from installed disk with loopback-only forwarding",monitor.exists())
   report["installed_disk_boot_attempted"]=True
   report["boot_start_elapsed_seconds"]=round(time.monotonic()-started,1)
  if index>=16:
   # Unauthenticated loopback-only probes. Never infer an admin setup or
   # functioning HLIB backend from TCP or an untrusted bootstrap certificate.
   report["network"]["http"]=probe_http(http_port)
   report["network"]["tls"]=probe_tls(https_port)
   report["network"]["anonymous_https"]=probe_https_anonymous(https_port)
  if index==20:
   # This is a read-only actual Chrome browser render of stock first login.
   # No synthetic or real password ever enters Chrome, stdout or artifacts.
   report["browser"]=capture_readonly_bootstrap_page(https_port)
   expect("real Chrome rendered stock first-login page and wrote screenshot",
          report["browser"].get("screenshot_captured") is True
          and report["browser"].get("dom_observed") is True
          and report["browser"].get("page",{}).get("visible_setup_text") is True)
   certificate=report["network"]["tls"]
   if not certificate.get("handshake") or not certificate.get("cert_sha256"):
    raise RuntimeError("no verified local stock TLS pin for synthetic API HIL")
   # Private HLIB is never checked out. Native TrueNAS calls use synthetic
   # accounts only, on the run-owned disk and isolated loopback transport.
   from stock_auth_hil import test_stock_host_login
   report["auth_hil"]=test_stock_host_login(https_port,certificate["cert_sha256"])
   expect("stock synthetic API experiment executed (not policy accepted)",
          report["auth_hil"].get("state")=="SOURCE_HYPOTHESIS_EXECUTED")

 expect("20 owned installer and disk boot framebuffer captures",len(report["screenshots"])==20)
 if len(report["screenshots"])==20:
  expect("screen changes after Yes on disposable virtual disk warning",
         report["screenshots"][6]["sha256"]!=report["screenshots"][5]["sha256"])
  expect("screen changed after bounded Web UI auth choice",
         any(f["sha256"]!=report["screenshots"][6]["sha256"] for f in report["screenshots"][7:]))
  expect("screen changes after bounded Legacy Boot action",
         any(f["sha256"]!=report["screenshots"][7]["sha256"] for f in report["screenshots"][8:]))

 report["qemu_actual_boot_elapsed_seconds"]=round(time.monotonic()-started,1)
 report["result"]="PASS_SYNTHETIC_EXPERIMENT_EXECUTED_NOT_ACCEPTED"
except Exception as exc:
 report["result"]="FAIL"
 report["failure_class"]=type(exc).__name__
 report["failure_category"]=str(exc).split(":")[0][:120] if isinstance(exc,RuntimeError) else type(exc).__name__
 report["first_failure_check"]=next((x["check"] for x in report["checks"] if x["status"]=="FAIL"),None)
finally:
 if guest is not None:
  try:
   if guest.poll() is None:guest.terminate()
   guest.communicate(timeout=10)
  except subprocess.TimeoutExpired:
   guest.kill();guest.communicate(timeout=5)
 if work is not None:
  shutil.rmtree(work,ignore_errors=True)
 report["cleanup"]="owned VM/ISO/temp disk destroyed"
 (result_dir/"stock-auth-method-report.json").write_text(json.dumps(report,indent=2)+"\n")
 print(json.dumps({"result":report["result"],
  "checks":len(report["checks"]),"screenshots":len(report["screenshots"]),
  "iso_verified":any(x["check"]=="complete official ISO cryptographic verification" and x["status"]=="PASS" for x in report["checks"]),
  "installer_reported_success":report.get("installer_reported_success",False),
  "disk_boot_attempted":report.get("installed_disk_boot_attempted",False),
  "webui_http_observed":report.get("network",{}).get("http",{}).get("response",False),
  "webui_tls_observed":report.get("network",{}).get("tls",{}).get("handshake",False),
  "guest_egress_allowed":False,
  "bootstrap_screenshot":report.get("browser",{}).get("screenshot_captured",False),
  "bootstrap_dom":report.get("browser",{}).get("dom_observed",False),
  "synthetic_hil_state":report.get("auth_hil",{}).get("state","NOT_RUN"),
  "semantic_auth_policy":report.get("auth_hil",{}).get("semantic_auth_policy","NOT_RUN"),
  "auth_logout":report.get("auth_hil",{}).get("auth_logout","NOT_RUN"),
  "no_role_login_outcome":report.get("auth_hil",{}).get("no_role_login","NOT_RUN"),
  "private_product_tested":False,
  "cleanup":report["cleanup"]}))
 if report["result"]!="PASS_SYNTHETIC_EXPERIMENT_EXECUTED_NOT_ACCEPTED":raise SystemExit(1)
