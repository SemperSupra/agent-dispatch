#!/usr/bin/env python3
"""Cross-architecture comparison of exact previously witnessed stock references.

Only byte identities, fixed categories, lexical overlap counts and identity
equality flags. No vendor names, raw symbols, paths, or semantic equivalence.
"""
import concurrent.futures,json,os,pathlib,re,sys,tempfile,unittest
from abi import PINS,metadata,symbols,dynamic,overlap
from census import TARGETS,extract,digest
from loader import UNIT_PINS,index_root,elf_identity,machine_matches,interpreter
from reference_graph import CANDIDATE_PINS,stock_inputs

P=pathlib.Path
LOG_NAMES={"syslog","vsyslog","openlog","closelog","setlogmask","__syslog_chk","__vsyslog_chk"}
SOCKET_NAMES={"socket","socketpair","connect","bind","listen","accept","accept4","sendto","recvfrom","sendmsg","recvmsg"}
STANDARD_NAMES=[
    ("C_RUNTIME",re.compile(r"libc(?:-[0-9.]+)?\.so(?:\.[0-9.]+)?\Z")),
    ("THREAD_RUNTIME",re.compile(r"libpthread(?:-[0-9.]+)?\.so(?:\.[0-9.]+)?\Z")),
    ("CXX_RUNTIME",re.compile(r"libstdc\+\+\.so(?:\.[0-9.]+)?\Z")),
    ("DYNAMIC_LOADER",re.compile(r"ld(?:-[A-Za-z0-9_.-]+)?\.so(?:\.[0-9.]+)?\Z")),
]
def standard_family(name,soname):
    return next((k for k,pat in STANDARD_NAMES if any(pat.fullmatch(n) for n in (name,soname) if n)),"OTHER")
def elf_kind(h,interp,soname):
    if h["type"]==2:return "ET_EXEC_DYNAMIC" if interp else "ET_EXEC_NO_INTERP"
    if h["type"]==3:
        if interp:return "ET_DYN_WITH_INTERP"
        if soname:return "ET_DYN_WITH_SONAME_NO_INTERP"
        return "ET_DYN_UNCLASSIFIED"
    return "OTHER"
def profile(p,expected):
    header=elf_identity(p)
    if not machine_matches(header,expected) or header["type"] not in (2,3):raise ValueError("candidate identity")
    need,soname=dynamic(metadata(p,"-d"));interp=interpreter(metadata(p,"-l"))
    imp,exp,func,rows,skipped=symbols(metadata(p,"--dyn-syms"))
    return {"name":p.name,"soname":soname,"imports":imp,"exports":exp,"functions":func,
        "needed":need,"facts":{"elfKind":elf_kind(header,interp,soname),
        "standardNameFamily":standard_family(p.name,soname),
        "importCount":len(imp),"exportCount":len(exp),"functionExportCount":len(func),
        "loggingImports":len(imp&LOG_NAMES),"loggingExports":len(exp&LOG_NAMES),
        "socketImports":len(imp&SOCKET_NAMES),"socketExports":len(exp&SOCKET_NAMES),
        "skippedSymbolNames":skipped,"dynamicNeededCount":len(need)}}
def compare(a,b):
    return {"sameRegularBasename":a["name"]==b["name"],
        "sameNonemptySoname":bool(a["soname"] and b["soname"] and a["soname"]==b["soname"]),
        "sameElfKind":a["facts"]["elfKind"]==b["facts"]["elfKind"],
        "imports":overlap(a["imports"],b["imports"]),"exports":overlap(a["exports"],b["exports"]),
        "functions":overlap(a["functions"],b["functions"]),"neededNames":overlap(a["needed"],b["needed"]),
        "semanticEquivalenceVerified":False}
def target_run(target,tmp,acquire_exact):
    version,url,size,pin,source=TARGETS[target];idx=0 if target=="7590" else 1
    tmp.mkdir();image=tmp/"image"
    identity=acquire_exact(image,url=url,expected_size=size,expected_sha256=pin)
    roots=extract(image,tmp);choices=[]
    for root in roots:
        names,_=index_root(root)
        if all(len(names[k])==1 for k in [*PINS,*UNIT_PINS]):choices.append((root,names))
    if len(choices)!=1:raise ValueError("root cardinality")
    root,names=choices[0]
    if any(digest(names[k][0])!=v[idx] for k,v in PINS.items()) or any(digest(names[k][0])!=v for k,v in UNIT_PINS.items()):
        raise ValueError("selected pin")
    _,hits,_,coverage=stock_inputs(root,set(CANDIDATE_PINS[target]))
    exact={}
    expected=elf_identity(names["meshd"][0])
    for h,paths in sorted(hits.items()):
        if len(paths)!=1:raise ValueError("candidate cardinality")
        p=next(iter(paths));exact[h]=profile(p,expected)
        if digest(p)!=h:raise ValueError("candidate drift")
    if digest(image)!=pin or any(digest(names[k][0])!=v[idx] for k,v in PINS.items()):raise ValueError("stock drift")
    return exact,{"imageIdentity":identity,"stockImageUnchanged":True,"selectedComponentsUnchanged":True,
                  "candidatePinsUnchanged":True,"candidateCount":len(exact),"coverage":dict(coverage),
                  "candidates":{h:d["facts"] for h,d in exact.items()}}
def main(out,donor):
    r={"schema":"public.stock-reference-homology/v1","status":"NOT_QUALIFIED",
       "targets":{},"pairs":[],"semanticEquivalenceVerified":False,"endpointOwnerVerified":False,
       "vendorExecuted":False,"signatureVerified":False}
    try:
        if os.geteuid()==0:raise ValueError("unprivileged required")
        sys.path.insert(0,str(donor/"scripts"))
        from fritz_qemu_user_probe import acquire_exact
        with tempfile.TemporaryDirectory(prefix="candidate-homology-") as d:
            root=P(d);exact={}
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                tasks={t:pool.submit(target_run,t,root/t,acquire_exact) for t in ("7590","3000")}
                for t,f in tasks.items():
                    try:exact[t],r["targets"][t]=f.result()
                    except Exception as e:r["targets"][t]={"errorClass":type(e).__name__}
            if len(exact)!=2:raise ValueError("missing target")
            for h,a in sorted(exact["7590"].items()):
                for j,b in sorted(exact["3000"].items()):
                    r["pairs"].append({"mipsSha256":h,"armSha256":j,**compare(a,b)})
            if len(r["pairs"])!=48:raise ValueError("pair cardinality")
            r["status"]="OBSERVED_LEXICAL_COMPARISON"
    except Exception as e:r["errorClass"]=type(e).__name__
    out.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("HOMOLOGY_RECEIPT",json.dumps(r,sort_keys=True),flush=True)
    return 0 if r["status"]=="OBSERVED_LEXICAL_COMPARISON" else 2

class Controls(unittest.TestCase):
    def fixture(self,name="private.so",soname="private.so",func={"alpha","beta"}):
        return {"name":name,"soname":soname,"functions":func,"exports":func|{"obj"},
            "imports":{"socket"},"needed":{"libc.so.6"},"facts":{"elfKind":"ET_DYN_WITH_SONAME_NO_INTERP"}}
    def test_equal_counts_not_equivalence(self):
        r=compare(self.fixture(),self.fixture(func={"gamma","delta"}))
        self.assertEqual(r["functions"]["common"],0);self.assertEqual(r["functions"]["a"],2)
        self.assertFalse(r["semanticEquivalenceVerified"])
    def test_equal_symbols(self):
        r=compare(self.fixture(),self.fixture())
        self.assertEqual(r["functions"]["jaccardBasisPoints"],10000);self.assertTrue(r["sameNonemptySoname"])
        self.assertNotIn("private",json.dumps(r));self.assertNotIn("alpha",json.dumps(r))
    def test_no_soname_equality(self):
        self.assertFalse(compare(self.fixture(soname=None),self.fixture(soname=None))["sameNonemptySoname"])
    def test_elf_kind(self):
        self.assertEqual(elf_kind({"type":3},"/interp",None),"ET_DYN_WITH_INTERP")
        self.assertEqual(elf_kind({"type":3},None,None),"ET_DYN_UNCLASSIFIED")
        self.assertEqual(elf_kind({"type":2},None,None),"ET_EXEC_NO_INTERP")
    def test_standard_names(self):
        self.assertEqual(standard_family("x","libc.so.6"),"C_RUNTIME")
        self.assertEqual(standard_family("libc.so.0-extra",None),"OTHER")

if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:unittest.main(argv=[sys.argv[0]])
    else:sys.exit(main(P(sys.argv[1]),P(sys.argv[2])))
