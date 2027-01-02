#!/usr/bin/env python3
"""D0k: stock reference census for an independently witnessed missing resource.

No raw address, path, source, trace, environment, or endpoint hash is exported.
Reference matches and stock unit declarations are leads, never ownership proof.
No service launch, protocol transaction, configuration or trust change here.
"""
import collections,hashlib,json,os,pathlib,re,shlex,stat,tempfile,unittest
from census import MAX_ENTRIES,MAX_FILE,MAX_SCAN,elf
from loader import contained_regular
from endpoint_context import canonical_endpoint

P=pathlib.Path
EXCLUDED={"proc","dev","sys","var","run","tmp"}
PATH_RE=re.compile(r"/[A-Za-z0-9_./+-]{1,103}\Z")
PATH_BYTE=b"[A-Za-z0-9_./+\\-]"
LIMIT=64
UNIT_LIMIT=65536

def matches(data,paths,terminated):
    return sum(bool(re.search(b"(?<!"+PATH_BYTE+b")"+re.escape(x.encode("ascii"))+
                  (b"\x00" if terminated else b"(?!"+PATH_BYTE+b")"),data)) for x in paths)

def unit_facts(root,data,paths):
    # Restricted stock fragment only. Drop-ins, specifiers, shell wrapping,
    # generated units and activation are not resolved by this parser.
    section=None;entries=[];listeners=0
    try: lines=data.decode("utf-8").splitlines()
    except UnicodeError:return None,0,False
    for line in lines:
        s=line.strip()
        if not s or s.startswith(("#",";")):continue
        if s.endswith("\\"):return None,0,False
        if s.startswith("[") and s.endswith("]"):section=s[1:-1];continue
        if "=" not in s:continue
        k,v=(x.strip() for x in s.split("=",1))
        if section=="Service" and k=="ExecStart":entries.append(v)
        if section=="Socket" and k in ("ListenStream","ListenDatagram","ListenSequentialPacket"):
            listeners+=v in paths
    exe=None
    if len(entries)==1:
        try:
            args=shlex.split(entries[0])
            if args and args[0].startswith("/") and not any(x in args[0] for x in ("$","%")):
                exe,_=contained_regular(root,args[0])
        except (OSError,ValueError):pass
    return exe,listeners,True

def screen(root,endpoints,consumer,prior_provider,overlay,byte_budget=MAX_SCAN):
    if len(endpoints)!=1 or any(not PATH_RE.fullmatch(x) or any(t in (".","..") for t in x.split("/")) for x in endpoints):
        raise ValueError("unadmitted reference")
    canonical={q for x in endpoints if (q:=canonical_endpoint(root,x)) is not None}-endpoints
    paths=endpoints|canonical
    rootdev=root.stat().st_dev
    counters=collections.Counter();sources=[];units=collections.defaultdict(list);total=0
    def error(_):counters["walkErrors"]+=1
    for folder,dirs,files in os.walk(root,followlinks=False,onerror=error):
        base=P(folder); keep=[]
        for name in sorted(dirs):
            q=base/name
            if (base==root and name in EXCLUDED) or q.is_symlink():continue
            if q.lstat().st_dev!=rootdev:
                counters["foreignMountsSkipped"]+=1;continue
            keep.append(name)
        dirs[:]=keep
        for name in sorted(files):
            counters["entries"]+=1
            if counters["entries"]>MAX_ENTRIES:raise ValueError("entry budget")
            q=base/name
            st=q.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_dev!=rootdev or ("/"+q.relative_to(root).as_posix())==overlay:continue
            if st.st_size>MAX_FILE or total+st.st_size>byte_budget:
                counters["budgetSkippedFiles"]+=1;continue
            data=q.read_bytes()
            if len(data)!=st.st_size:raise ValueError("read drift")
            total+=len(data);counters["scannedFiles"]+=1
            abi=elf(data)
            is_unit=name.endswith((".service",".socket")) and len(data)<=UNIT_LIMIT and "\x00" not in data[:UNIT_LIMIT].decode("utf-8","replace")
            is_text=False
            if abi is None and b"\x00" not in data:
                try:data.decode("utf-8");is_text=True
                except UnicodeError:pass
            kind="ELF" if abi else "UNIT_FRAGMENT" if is_unit else "SCRIPT" if is_text and data.startswith(b"#!") else "TEXT" if is_text else "OTHER_BINARY"
            raw=matches(data,endpoints,not is_text)
            alias=matches(data,canonical,not is_text)
            if is_unit:
                counters["unitFragments"]+=1
                entry,listen,parsed=unit_facts(root,data,paths)
                if not parsed:counters["unsupportedUnitFragments"]+=1
                if entry is not None:units[entry].append(hashlib.sha256(data).hexdigest())
            else:listen=0
            if raw or alias or listen:
                sources.append((q,{"sourceSha256":hashlib.sha256(data).hexdigest(),"kind":kind,
                    "role":"CONSUMER" if q==consumer else "PREVIOUS_PROVIDER" if q==prior_provider else "OTHER",
                    "literalReferenceCount":raw,"canonicalAliasReferenceCount":alias,
                    "socketDirectiveMatchCount":listen}))
    rows=[]
    for q,r in sources:
        refs=sorted(set(units[q]))
        rows.append(dict(r,directExecStartUnitCount=len(refs),directExecStartUnitSha256=refs[:LIMIT],
                         unitAssociationTruncated=len(refs)>LIMIT))
    rows.sort(key=lambda x:(-x["socketDirectiveMatchCount"],-x["directExecStartUnitCount"],x["sourceSha256"],x["role"]))
    return {"claim":"BOUNDED_STOCK_REFERENCE_AND_UNIT_ASSOCIATION",
            "observedResourceCount":len(endpoints),"canonicalAliasCount":len(canonical),
            "scannedBytes":total,"coverage":dict(counters),
            "eligibleScanComplete":not any(counters[k] for k in ("budgetSkippedFiles","walkErrors","foreignMountsSkipped")),
            "excludedRuntimeTrees":sorted(EXCLUDED),"candidateCount":len(rows),
            "candidateListTruncated":len(rows)>LIMIT,"candidates":rows[:LIMIT],
            "endpointOwnerVerified":False,"serviceReadyVerified":False,
            "absenceProven":False,"unitActivationResolved":False}

class Controls(unittest.TestCase):
    def fixture(self,root):
        (root/"bin").mkdir();(root/"etc").mkdir()
        consumer=root/"bin/consumer";consumer.write_bytes(b"\x7fELF\x01\x01"+b"\x00"*14+b"/sandbox/fixture\x00")
        provider=root/"bin/provider";provider.write_bytes(b"#!/bin/sh\n# unrelated\n")
        other=root/"bin/other";other.write_bytes(b"#!/bin/sh\n# /sandbox/fixture\n")
        (root/"etc/other.service").write_text("[Service]\nExecStart=/bin/other\n")
        (root/"etc/other.socket").write_text("[Socket]\nListenDatagram=/sandbox/fixture\n")
        (root/"etc/noise").write_text("/sandbox/fixture-extra /else/sandbox/fixture")
        return consumer,provider
    def test_reference_roles_and_declaration(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);c,p=self.fixture(root)
            r=screen(root,{"/sandbox/fixture"},c,p,"/.cre-qemu-static")
            self.assertEqual(r["candidateCount"],3)
            self.assertEqual(sum(x["directExecStartUnitCount"] for x in r["candidates"]),1)
            self.assertEqual(sum(x["socketDirectiveMatchCount"] for x in r["candidates"]),1)
            self.assertFalse(r["endpointOwnerVerified"]);self.assertFalse(r["absenceProven"])
            self.assertNotIn("fixture",json.dumps(r));self.assertNotIn("/bin/",json.dumps(r))
    def test_exclusion_and_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);c,p=self.fixture(root)
            (root/"var").mkdir();(root/"var/secret").write_text("/sandbox/fixture")
            (root/"external").symlink_to(root/"etc/noise")
            r=screen(root,{"/sandbox/fixture"},c,p,"/.cre-qemu-static")
            self.assertEqual(r["candidateCount"],3)
    def test_budget_and_no_absence(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);c,p=self.fixture(root)
            r=screen(root,{"/sandbox/fixture"},c,p,"/.cre-qemu-static",0)
            self.assertFalse(r["eligibleScanComplete"]);self.assertEqual(r["candidateCount"],0)
            self.assertFalse(r["absenceProven"])
    def test_unadmitted_resource(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);c,p=self.fixture(root)
            for x in (set(),{"/a","/b"},{"/a/../b"},{"relative"}):
                with self.assertRaises(ValueError):screen(root,x,c,p,"/.cre-qemu-static")
    def test_unit_parser_refuses_continuation(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(unit_facts(P(d),b"[Socket]\nListenStream=/sandbox/fixture\\\n", {"/sandbox/fixture"}),(None,0,False))

if __name__=="__main__":unittest.main()
