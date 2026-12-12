#!/usr/bin/env python3
"""Bounded stock logging declaration inventory; no original code executed."""
import collections,concurrent.futures,json,os,pathlib,re,shlex,stat,sys,tempfile,unittest
from census import TARGETS,extract,digest,MAX_ENTRIES
from loader import index_root,UNIT_PINS,contained_regular,elf_identity
from abi import PINS
from owner_reference import EXCLUDED
P=pathlib.Path
NAMES={"syslogd","klogd","logd","systemd-journald","syslog-ng","rsyslogd"}
UNIT_BYTES=65536
TEXT_BUDGET=32*1024*1024
TOKEN=re.compile(r"(?<![A-Za-z0-9_.-])(?:syslogd|klogd|logd|systemd-journald|syslog-ng|rsyslogd)(?![A-Za-z0-9_.-])")
def entry_facts(root,data):
    refs=0;resolved=0;direct=0
    for line in data.splitlines():
        s=line.strip()
        if not s.startswith("ExecStart="):continue
        try:args=shlex.split(s.split("=",1)[1])
        except ValueError:continue
        if not args:continue
        cmd=P(args[0]).name
        if cmd not in NAMES and not (cmd=="busybox" and len(args)>1 and args[1] in NAMES):continue
        refs+=1
        if args[0].startswith("/") and not any(x in args[0] for x in ("$","%")):
            try:p,_=contained_regular(root,args[0]);resolved+=1;direct+=bool(elf_identity(p))
            except (OSError,ValueError):pass
    return refs,resolved,direct
def scan(root):
    counts=collections.Counter();rows=[];total=0
    for folder,dirs,files in os.walk(root,followlinks=False):
        base=P(folder);dirs[:]=sorted(n for n in dirs if not (base/n).is_symlink() and not (base==root and n in EXCLUDED))
        for name in sorted(files):
            counts["entries"]+=1
            if counts["entries"]>MAX_ENTRIES:raise ValueError("entry budget")
            p=base/name;st=p.lstat()
            if name in NAMES:
                if stat.S_ISLNK(st.st_mode):
                    counts["namedSymlinks"]+=1
                    try:q,_=contained_regular(root,"/"+p.relative_to(root).as_posix());rows.append({"kind":"RESOLVED_NAMED_LINK","sha256":digest(q),"elf":bool(elf_identity(q))})
                    except (OSError,ValueError):counts["unresolvedNamedLinks"]+=1
                elif stat.S_ISREG(st.st_mode):
                    rows.append({"kind":"NAMED_REGULAR","sha256":digest(p),"elf":bool(elf_identity(p))})
            if not stat.S_ISREG(st.st_mode):continue
            if not (name.endswith((".service",".socket",".sh",".conf")) or base==root/"etc" or "init.d" in p.relative_to(root).parts):continue
            if st.st_size>UNIT_BYTES or total+st.st_size>TEXT_BUDGET:counts["textSkipped"]+=1;continue
            data=p.read_bytes();total+=len(data)
            if b"\x00" in data:continue
            try:s=data.decode("utf-8")
            except UnicodeError:continue
            counts["textFiles"]+=1
            ref=bool(TOKEN.search(s));literal=bool(re.search(r"(?<![A-Za-z0-9_./-])/dev/log(?![A-Za-z0-9_./-])",s))
            a,b,c=entry_facts(root,s)
            if ref or literal:
                rows.append({"kind":"UNIT" if name.endswith((".service",".socket")) else "TEXT",
                             "sha256":digest(p),"conventionalNameReference":ref,"standardPathReference":literal,
                             "directLoggingExecStarts":a,"resolvedExecStarts":b,"elfExecStarts":c})
    if len(rows)>128:raise ValueError("candidate budget")
    return {"claim":"STOCK_LOGGING_DECLARATION_LEADS","counts":dict(counts),"candidateRows":rows,
            "textBytes":total,"stockLoggerOwnerVerified":False,"activationVerified":False}
def target(t,root,acquire):
    root.mkdir();version,url,size,pin,source=TARGETS[t];idx=0 if t=="7590" else 1
    image=root/"image";identity=acquire(image,url=url,expected_size=size,expected_sha256=pin);choices=[]
    for r in extract(image,root):
        names,_=index_root(r)
        if all(len(names[k])==1 for k in [*PINS,*UNIT_PINS]):choices.append((r,names))
    if len(choices)!=1:raise ValueError("root cardinality")
    r,n=choices[0]
    if any(digest(n[k][0])!=v[idx] for k,v in PINS.items()) or any(digest(n[k][0])!=v for k,v in UNIT_PINS.items()):raise ValueError("pin")
    report=scan(r)
    if digest(image)!=pin:raise ValueError("image drift")
    return {"imageIdentity":identity,"stockImageUnchanged":True,**report}
def main(out,donor):
    r={"schema":"public.stock-logging-declarations/v1","status":"NOT_QUALIFIED","targets":{},"vendorExecuted":False}
    try:
        if os.geteuid()==0:raise ValueError("unprivileged required")
        sys.path.insert(0,str(donor/"scripts"))
        from fritz_qemu_user_probe import acquire_exact
        with tempfile.TemporaryDirectory(prefix="logging-audit-") as d:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                tasks={t:pool.submit(target,t,P(d)/t,acquire_exact) for t in ("7590","3000")}
                for t,f in tasks.items():
                    try:r["targets"][t]=f.result()
                    except Exception as e:r["targets"][t]={"errorClass":type(e).__name__}
        if all(x.get("stockImageUnchanged") is True for x in r["targets"].values()):r["status"]="OBSERVED_DECLARATIONS"
    except Exception as e:r["errorClass"]=type(e).__name__
    out.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("LOGGER_AUDIT_RECEIPT",json.dumps(r,sort_keys=True),flush=True)
    return 0 if r["status"]=="OBSERVED_DECLARATIONS" else 2
class Controls(unittest.TestCase):
    def test_direct_and_false_token(self):
        with tempfile.TemporaryDirectory() as d:
            r=P(d);(r/"etc").mkdir();(r/"bin").mkdir();(r/"bin/syslogd").write_bytes(b"fixture")
            (r/"etc/a.service").write_text("[Service]\nExecStart=/bin/syslogd\n")
            (r/"etc/b.service").write_text("[Service]\nExecStart=/bin/notsyslogd\n")
            z=scan(r);self.assertEqual(sum(x.get("directLoggingExecStarts",0) for x in z["candidateRows"]),1)
            self.assertNotIn("fixture",json.dumps(z));self.assertFalse(z["activationVerified"])
    def test_excluded_runtime(self):
        with tempfile.TemporaryDirectory() as d:
            r=P(d);(r/"var").mkdir();(r/"var/a.sh").write_text("syslogd")
            self.assertEqual(scan(r)["candidateRows"],[])
    def test_named_link(self):
        with tempfile.TemporaryDirectory() as d:
            r=P(d);(r/"bin").mkdir();(r/"bin/busybox").write_bytes(b"x")
            (r/"bin/syslogd").symlink_to("/bin/busybox")
            self.assertEqual(scan(r)["candidateRows"][0]["kind"],"RESOLVED_NAMED_LINK")
if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:unittest.main(argv=[sys.argv[0]])
    else:sys.exit(main(P(sys.argv[1]),P(sys.argv[2])))
