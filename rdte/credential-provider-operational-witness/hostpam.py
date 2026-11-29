#!/usr/bin/env python3
"""Root-only PAM/NSS oracle for disposable synthetic public runner accounts.

One password is read once through stdin, no network, no file storage or logging.
A real production daemon must have a stronger IPC and rate-limiting design.
"""
import ctypes as c
import grp,json,os,pwd,re,sys
P=c.CDLL("libpam.so.0");L=c.CDLL("libc.so.6")
class Msg(c.Structure):
 _fields_=[("style",c.c_int),("msg",c.c_char_p)]
class Res(c.Structure):
 _fields_=[("resp",c.c_void_p),("retcode",c.c_int)]
CB=c.CFUNCTYPE(c.c_int,c.c_int,c.POINTER(c.POINTER(Msg)),c.POINTER(c.POINTER(Res)),c.c_void_p)
class Conv(c.Structure):
 _fields_=[("fn",CB),("data",c.c_void_p)]
L.calloc.argtypes=[c.c_size_t,c.c_size_t];L.calloc.restype=c.c_void_p
L.strdup.argtypes=[c.c_char_p];L.strdup.restype=c.c_void_p
L.free.argtypes=[c.c_void_p]
P.pam_start.argtypes=[c.c_char_p,c.c_char_p,c.POINTER(Conv),c.POINTER(c.c_void_p)]
P.pam_authenticate.argtypes=[c.c_void_p,c.c_int];P.pam_acct_mgmt.argtypes=[c.c_void_p,c.c_int];P.pam_end.argtypes=[c.c_void_p,c.c_int]
def authenticate(user,password):
 @CB
 def conversation(n,msgs,replies,unused):
  if n<1 or n>32:return 19
  mem=L.calloc(n,c.sizeof(Res))
  if not mem:return 5
  r=c.cast(mem,c.POINTER(Res))
  for i in range(n):
   style=msgs[i].contents.style
   if style in (1,2):
    r[i].resp=L.strdup((password if style==1 else user).encode())
    if r[i].resp:continue
   elif style in (3,4):continue
   for j in range(i+1):
    if r[j].resp:L.free(r[j].resp)
   L.free(mem);return 19
  replies[0]=r;return 0
 h=c.c_void_p()
 fun=Conv(conversation,None)
 started=P.pam_start(b"other",user.encode(),c.byref(fun),c.byref(h))
 if started:return (started,None,None)
 try:return (0,int(P.pam_authenticate(h,1)),int(P.pam_acct_mgmt(h,1)))
 finally:P.pam_end(h,0)
def main():
 if os.geteuid()!=0:raise PermissionError("disposable root fixture only")
 r=json.loads(sys.stdin.read(4096))
 if set(r)!={"user","password","group"}:raise ValueError("fixture schema")
 user=r["user"];password=r["password"];group=r["group"]
 if not isinstance(user,str) or not re.fullmatch(r"hlibpub[a-f0-9]{8}",user):raise ValueError("wrong synthetic user")
 if not isinstance(group,str) or not re.fullmatch(r"hlibgrp[a-f0-9]{8}",group):raise ValueError("wrong synthetic group")
 if not isinstance(password,str) or not (8<=len(password)<=256):raise ValueError("password length")
 try:
  p=pwd.getpwnam(user); g=grp.getgrnam(group)
  group_ok=g.gr_gid in os.getgrouplist(user,p.pw_gid)
 except KeyError:group_ok=False
 if not group_ok:
  print(json.dumps({"allowed":False,"group":False,"pam_auth":None,"pam_account":None}))
  return
 started,auth,account=authenticate(user,password)
 allowed=started==0 and auth==0 and account==0
 print(json.dumps({"allowed":allowed,"group":True,"pam_auth":auth,"pam_account":account}))
if __name__=="__main__":
 try:main()
 except Exception:
  print(json.dumps({"allowed":False,"error":"host_oracle_unavailable"}))
  raise SystemExit(1)
