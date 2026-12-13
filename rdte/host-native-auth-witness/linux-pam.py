#!/usr/bin/env python3
"""Native Linux PAM/NSS acceptance witness using only synthetic local accounts.
This is a disposable public GitHub runner fixture; no production account changes.
"""
import ctypes as c
import grp
import json
import os
import pwd
import secrets
import shutil
import tempfile
import subprocess
import sys
from pathlib import Path

P = c.CDLL("libpam.so.0")
L = c.CDLL("libc.so.6")
class Message(c.Structure):
    _fields_ = [("style", c.c_int), ("msg", c.c_char_p)]
class Response(c.Structure):
    _fields_ = [("resp", c.c_void_p), ("retcode", c.c_int)]
ConvFunc = c.CFUNCTYPE(c.c_int,c.c_int,c.POINTER(c.POINTER(Message)),
                     c.POINTER(c.POINTER(Response)),c.c_void_p)
class Conv(c.Structure):
    _fields_ = [("func", ConvFunc), ("data", c.c_void_p)]
L.calloc.argtypes=[c.c_size_t,c.c_size_t];L.calloc.restype=c.c_void_p
L.strdup.argtypes=[c.c_char_p];L.strdup.restype=c.c_void_p
L.free.argtypes=[c.c_void_p]
P.pam_start.argtypes=[c.c_char_p,c.c_char_p,c.POINTER(Conv),c.POINTER(c.c_void_p)]
P.pam_authenticate.argtypes=[c.c_void_p,c.c_int]
P.pam_acct_mgmt.argtypes=[c.c_void_p,c.c_int]
P.pam_end.argtypes=[c.c_void_p,c.c_int]

def pam_authenticate(user,password):
    @ConvFunc
    def handle(n,messages,responses,unused):
        if n < 1 or n > 32:
            return 19
        mem=L.calloc(n,c.sizeof(Response))
        if not mem:
            return 5
        items=c.cast(mem,c.POINTER(Response))
        for i in range(n):
            style=messages[i].contents.style
            if style in (1,2):
                prompt=(password if style==1 else user).encode()
                items[i].resp=L.strdup(prompt)
                if items[i].resp:
                    continue
            elif style in (3,4):
                continue
            for j in range(i+1):
                if items[j].resp:
                    L.free(items[j].resp)
            L.free(mem)
            return 19
        responses[0]=items
        return 0
    session=c.c_void_p()
    callback=Conv(handle,None)
    rc=P.pam_start(b"other",user.encode(),c.byref(callback),c.byref(session))
    if rc:
        return {"start":rc,"auth":None,"account":None}
    try:
        a=P.pam_authenticate(session,1)  # PAM_DISALLOW_NULL_AUTHTOK
        state=P.pam_acct_mgmt(session,1)
        return {"start":0,"auth":int(a),"account":int(state)}
    finally:
        P.pam_end(session,rc)

def run(*args, input=None):
    return subprocess.run(args,input=input,text=True,check=True,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE)

def check(name,passed,detail=None):
    result={"test":name,"result":"PASS" if passed else "FAIL"}
    if detail is not None:
        result["detail"]=detail
    checks.append(result)
    if not passed:
        raise RuntimeError("synthetic Linux fixture check failed: "+name)

if len(sys.argv)>1 and sys.argv[1]=="child":
    request=json.load(sys.stdin)
    r=pam_authenticate(request["user"],request["password"])
    print(json.dumps({"euid":os.geteuid(),"auth":r["auth"],"account":r["account"]}))
    sys.exit(0)

checks=[]
report={"schema":"public.synthetic-linux-pam-nss/v1","platform":"linux",
        "private_product_tested":False,"logged_credentials":False,
        "scope":"existing PAM other stack/NSS on isolated Ubuntu runner",
        "checks":checks,"cleanup":"pending","result":"INCOMPLETE"}
users=[]
groups=[]
probe_dir=None
prefix="authfixture"+secrets.token_hex(4)
userspec=[(prefix+"a",secrets.token_urlsafe(32)),(prefix+"b",secrets.token_urlsafe(32))]
report["runtime_distribution"]=Path("/etc/os-release").read_text().splitlines()[0][:100]
try:
    if os.geteuid()!=0:
        raise RuntimeError("synthetic fixture requires root on disposable runner")
    for user,password in userspec:
        run("useradd","-M","-U","-s","/usr/sbin/nologin",user)
        users.append(user)
        run("chpasswd",input=user+":"+password+"\n")
    first,password1=userspec[0]
    second,password2=userspec[1]
    a=pwd.getpwnam(first)
    uid1=a.pw_uid
    check("native NSS resolves synthetic local user and primary group",
          a.pw_gid in os.getgrouplist(first,a.pw_gid))
    # Check the account really originated from the disposable local file.
    check("synthetic authority is local passwd file",
          any(line.split(":")[0]==first for line in Path("/etc/passwd").read_text().splitlines()))
    r=pam_authenticate(first,password1)
    check("PAM accepts correct local password and account policy",
          r["auth"]==0 and r["account"]==0,{"pam_auth":r["auth"],"pam_account":r["account"]})
    wrong=secrets.token_urlsafe(32)
    r=pam_authenticate(first,wrong)
    check("PAM refuses incorrect password",r["auth"]!=0,{"pam_auth":r["auth"]})
    changed=secrets.token_urlsafe(32)
    run("chpasswd",input=first+":"+changed+"\n")
    r=pam_authenticate(first,password1)
    check("PAM rejects previous password after native change",r["auth"]!=0)
    r=pam_authenticate(first,changed)
    check("PAM accepts changed password",r["auth"]==0 and r["account"]==0)
    extra=prefix+"grp"
    run("groupadd",extra)
    groups.append(extra)
    run("usermod","-aG",extra,first)
    check("NSS new supplementary group observable",grp.getgrnam(extra).gr_gid in os.getgrouplist(first,a.pw_gid))
    run("gpasswd","-d",first,extra)
    check("NSS removed group observable",grp.getgrnam(extra).gr_gid not in os.getgrouplist(first,a.pw_gid))
    run("usermod","-L",first)
    r=pam_authenticate(first,changed)
    check("PAM password lock refuses authentication",r["auth"]!=0,{"pam_auth":r["auth"],"pam_account":r["account"]})
    report["password_lock_account_result"]=r["account"]
    run("usermod","-U",first)
    run("usermod","-e","1970-01-02",first)
    r=pam_authenticate(first,changed)
    check("PAM account expiry rejects account",r["account"]!=0,{"pam_auth":r["auth"],"pam_account":r["account"]})
    run("usermod","-e","",first)
    # Ordinary, non-root PAM invocation. Credentials passed via stdin, never CLI args.
    # GitHub's checkout tree can be private to the runner account. Copy ONLY
    # this synthetic public probe source (no passwords/data) to a dedicated
    # read/execute directory under /tmp for our disposable ordinary user.
    probe_dir=tempfile.mkdtemp(prefix="hlib-public-pam-",dir="/tmp")
    os.chmod(probe_dir,0o755)
    child=str(Path(probe_dir)/"pam-probe.py")
    shutil.copyfile(Path(__file__).resolve(),child)
    os.chmod(child,0o644)
    run("runuser","-u",first,"--","test","-r",child)
    check("unprivileged caller can read synthetic probe without repo access",True)
    same=run("runuser","-u",first,"--",sys.executable,child,"child",
             input=json.dumps({"user":first,"password":changed}))
    same_result=json.loads(same.stdout)
    check("unprivileged PAM authenticates own local account",
          same_result["euid"]==uid1 and same_result["auth"]==0 and same_result["account"]==0)
    cross=run("runuser","-u",first,"--",sys.executable,child,"child",
              input=json.dumps({"user":second,"password":password2}))
    cross_result=json.loads(cross.stdout)
    check("unprivileged PAM cannot verify another local account",
          cross_result["euid"]==uid1 and cross_result["auth"]!=0,
          {"pam_auth":cross_result["auth"],"pam_account":cross_result["account"]})
    run("userdel",first);users.remove(first)
    r=pam_authenticate(first,changed)
    check("deleted account no longer authenticates",r["auth"]!=0 and r["account"]!=0)
    newpassword=secrets.token_urlsafe(32)
    run("useradd","-M","-U","-u",str(uid1),"-s","/usr/sbin/nologin",first)
    users.append(first)
    run("chpasswd",input=first+":"+newpassword+"\n")
    check("Linux allows reuse of previous UID",pwd.getpwnam(first).pw_uid==uid1)
    r=pam_authenticate(first,changed)
    check("recreated UID rejects former password",r["auth"]!=0)
    r=pam_authenticate(first,newpassword)
    check("recreated UID accepts new password",r["auth"]==0 and r["account"]==0)
    report["result"]="PASS"
except Exception as exc:
    report["result"]="FAIL"
    report["failure_class"]=type(exc).__name__
    report["failure_message"]=str(exc)[:160]  # no passwords printed
finally:
    if probe_dir:
        shutil.rmtree(probe_dir,ignore_errors=True)
    for user in reversed(users):
        subprocess.run(["userdel",user],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for group in groups:
        subprocess.run(["groupdel",group],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    residue=[]
    for user,_ in userspec:
        try:
            pwd.getpwnam(user)
            residue.append("user")
        except KeyError:
            pass
    for group in groups:
        try:
            grp.getgrnam(group)
            residue.append("group")
        except KeyError:
            pass
    report["cleanup"]="PASS" if not residue else "FAIL"
    directory=Path(__file__).parent/"results"
    directory.mkdir(exist_ok=True)
    (directory/"linux-report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(json.dumps({"result":report["result"],"cases":len(checks),"cleanup":report["cleanup"],
                      "private_product_tested":False}))
    if report["result"]!="PASS" or report["cleanup"]!="PASS":
        sys.exit(1)
