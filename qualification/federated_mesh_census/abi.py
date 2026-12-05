#!/usr/bin/env python3
"""Compare bounded dynamic ABI metadata from exact, publicly retrieved ELF candidates.

Only component names previously identified, byte identities, counts, and fixed
component-to-component NEEDED edges are retained. Symbol text and arbitrary
dependency names remain in disposable memory. No code or services execute.
"""
import json,os,pathlib,re,struct,subprocess,sys,tempfile,unittest
from census import TARGETS,extract,elf,digest,MAX_ENTRIES,MAX_FILE
P=pathlib.Path
PINS={
"meshd":("b2535ca6f9be85afc217ab2fed40427133af6af0abf0065dfe94c82a1df5a223","9d7f499b90d31ad13786992519fbd7d6ca9c41a2f8a1bc85b8aaf48a18dee4b5"),
"libmeshd.so.0":("9b05ed5d816bd6903ee707d35f2f1e24823ba74cca83e8602411e407eac7d4c3","0fe4dbcfe91e6975a69dfb211f895e42d217beefe11d878afb1c82861cc4b9c1"),
"libavmuspmesh.so.1.0.0":("c24557d8e927ba4d9abddd6486b7b6ad18a2ceb93b3d8c0cc2236f9ae1433543","a24880efbea7fdd6a74d68b76025c529a59ba19308e0c6bdbcfc3872536e2e2f"),
"libmesh_shared.so.0":("d7f5de6e4f79973a0a1c4b1b0230e8bb812ce1f1691b80bb39d273d55a7023d0","f4d82d1028d97657d57eaffb2a964548f3241e41272bd4240fd2c905a026e6dd"),
"libmesh_plugin.so":("fa5f016afe7c79c79d115fa15b9ba96db0b9d0b9eb2bae2fb7f6564643b185ea","25cc1e4d2d9f209ef4ea3047076bcf7823e785588ac8230477e9ec852b310c2c"),
"libmesh_plcservice.so.0":("6809d7f831019c93de00f1a97a365087a4cdadc2c37fa8942c61288e53a93cb3","6a113887c57590532d84799b8f9976009ef7e2ffe1ad2bca8e7d1a7e1dc2e67a"),
"libavmmeshlogin.so.0.0.0":("e2c86804d7190bf6d422b3e2d9130220c534c32147dabbedad70a0b7741bdf8b","8a8913ddfa5ea41e97659a00701eb6c30429d7265fa378442b91e80c6d7a6677"),
}
SAFE=re.compile(r"^[A-Za-z0-9_.$+@-]{1,512}$")
MAX_OUTPUT=8*1024*1024
MAX_SYMBOLS=20000

def metadata(path,flag):
    p=subprocess.run(["readelf","-W",flag,str(path)],capture_output=True,timeout=20,
        env={**os.environ,"LC_ALL":"C"})
    if p.returncode!=0 or len(p.stdout)>MAX_OUTPUT or p.stderr:
        raise ValueError("readelf rejected or exceeded bound")
    return p.stdout.decode("utf-8","strict")

def dynamic(raw):
    needed=set();sonames=set()
    for line in raw.splitlines():
        if "(NEEDED)" in line or "(SONAME)" in line:
            m=re.search(r"\((NEEDED|SONAME)\)\s+[^[]*\[([^\]]+)\]\s*$",line)
            if not m or not SAFE.fullmatch(m[2]):raise ValueError("dynamic name shape")
            (needed if m[1]=="NEEDED" else sonames).add(m[2])
    if len(sonames)>1 or len(needed)>256:raise ValueError("dynamic cardinality")
    return needed,next(iter(sonames),None)

def symbols(raw):
    imports=set();exports=set();functions=set();skipped=0;rows=0
    for line in raw.splitlines():
        fields=line.split(maxsplit=7)
        if not fields or not re.fullmatch(r"\d+:",fields[0]):continue
        rows+=1
        if rows>MAX_SYMBOLS:raise ValueError("symbol budget")
        if len(fields)!=8:continue # null entry or unnamed symbol
        _,value,size,kind,bind,vis,ndx,name=fields
        if bind not in ("GLOBAL","WEAK","UNIQUE"):continue
        # Drop ELF symbol version suffix and readelf's trailing version index;
        # this measures lexical overlap, never ABI or function equivalence.
        name=name.split()[0].split("@",1)[0]
        if not SAFE.fullmatch(name):skipped+=1;continue
        if ndx=="UND":imports.add(name)
        elif vis in ("DEFAULT","PROTECTED"):
            exports.add(name)
            if kind in ("FUNC","IFUNC"):functions.add(name)
    return imports,exports,functions,rows,skipped

def overlap(a,b):
    common=len(a&b);union=len(a|b)
    return {"a":len(a),"b":len(b),"common":common,"union":union,
            "jaccardBasisPoints":round(10000*common/union) if union else None}

def inventory(roots,target):
    index=0 if target=="7590" else 1
    candidates={k:[] for k in PINS};files=set();units={};entries=0
    for root in roots:
        for folder,dirs,names in os.walk(root,followlinks=False):
            dirs[:]=sorted(n for n in dirs if not (P(folder)/n).is_symlink())
            for name in sorted(names):
                entries+=1
                if entries>MAX_ENTRIES:raise ValueError("entry budget")
                p=P(folder)/name
                if p.is_symlink():continue
                if not p.is_file():continue
                files.add(name)
                if name in PINS:candidates[name].append(p)
                if name in ("meshd.service","meshd_config.service") and p.stat().st_size<=65536:
                    units.setdefault(name,[]).append(p)
    exact={}
    for name,paths in candidates.items():
        if len(paths)!=1:raise ValueError("candidate cardinality")
        p=paths[0]
        if p.stat().st_size>MAX_FILE or digest(p)!=PINS[name][index]:raise ValueError("candidate identity")
        with p.open("rb") as f:header=elf(f.read(20))
        if not header or header["machine"]!=(8 if index==0 else 40):raise ValueError("machine identity")
        needed,soname=dynamic(metadata(p,"-d"))
        imp,exp,func,rows,skipped=symbols(metadata(p,"--dyn-syms"))
        exact[name]=dict(path=p,needed=needed,soname=soname,imports=imp,exports=exp,
                         functions=func,rows=rows,skipped=skipped,abi=header)
    aliases={}
    for name,data in exact.items():
        for alias in (name,data["soname"]):
            if alias is None:continue
            if alias in aliases and aliases[alias]!=name:raise ValueError("ambiguous component alias")
            aliases[alias]=name
    public={}
    for name,d in exact.items():
        public[name]=dict(sha256=PINS[name][index],abi=d["abi"],neededCount=len(d["needed"]),
            observedRegularFilenameMatches=len(d["needed"]&files),
            selectedNeededEdges=sorted({aliases[n] for n in d["needed"] if n in aliases and aliases[n]!=name}),
            dynamicSymbolRows=d["rows"],normalizedImports=len(d["imports"]),
            normalizedExports=len(d["exports"]),functionExports=len(d["functions"]),
            skippedSymbolNames=d["skipped"])
    service={}
    for name,paths in units.items():
        service[name]=dict(regularFileCount=len(paths),hashes=sorted(digest(p) for p in paths),
            explicitExecStartPresent=any(re.search(r"(?m)^\s*ExecStart\s*=",p.read_text(errors="replace")) for p in paths))
    return exact,dict(components=public,serviceUnits=service,entries=entries)

def inspect(target,root,donor):
    version,url,size,pin,source=TARGETS[target]
    sys.path.insert(0,str(donor/"scripts"))
    from fritz_qemu_user_probe import acquire_exact
    image=root/"image"
    identity=acquire_exact(image,url=url,expected_size=size,expected_sha256=pin)
    roots=extract(image,root)
    exact,report=inventory(roots,target)
    if digest(image)!=pin:raise ValueError("image drift")
    for d in exact.values():d.pop("path",None)
    report.update(imageIdentity=identity,sourceClass=source,version=version)
    return exact,report

def main(out,donor):
    report=dict(schema="public.cross-architecture-component-abi/v1",targets={},
                comparisons={},qualification="NOT_QUALIFIED",
                firmwareExecuted=False,protocolRecovered=False,signatureVerified=False,
                privateCustody=False,semanticEquivalenceProven=False,
                comparisonScope="normalized dynamic symbol names only; version suffix ignored; counts not call graphs")
    exact={}
    if os.geteuid()==0:raise ValueError("unprivileged inspection required")
    with tempfile.TemporaryDirectory(prefix="component-abi-") as tmp:
        for target in ("7590","3000"):
            root=P(tmp)/target;root.mkdir()
            try:
                exact[target],report["targets"][target]=inspect(target,root,donor)
                print("ABI_TARGET",target,"PASS",len(exact[target]),flush=True)
            except Exception as e:
                report["targets"][target]={"status":"NOT_QUALIFIED","errorClass":type(e).__name__}
                print("ABI_TARGET",target,"NOT_QUALIFIED",type(e).__name__,flush=True)
        if len(exact)==2:
            for name in PINS:
                a,b=(exact[t][name] for t in ("7590","3000"))
                report["comparisons"][name]={
                    "imports":overlap(a["imports"],b["imports"]),
                    "exports":overlap(a["exports"],b["exports"]),
                    "functionExports":overlap(a["functions"],b["functions"]),
                    "neededNames":overlap(a["needed"],b["needed"])}
            report["qualification"]="PASS_STATIC_ABI"
    out.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    for t,target in report["targets"].items():
        for name,c in target.get("components",{}).items():
            print("ABI_COMPONENT",t,name,"needed",c["neededCount"],"regularFilenameMatches",
                  c["observedRegularFilenameMatches"],"selectedEdges",",".join(c["selectedNeededEdges"]),
                  "imports",c["normalizedImports"],"exports",c["normalizedExports"],"func",c["functionExports"],flush=True)
        print("ABI_SERVICE_UNITS",t,json.dumps(target.get("serviceUnits",{}),sort_keys=True),flush=True)
    for name,c in report["comparisons"].items():
        print("ABI_COMPARE",name,json.dumps(c,sort_keys=True),flush=True)
    print("ABI_VERDICT",report["qualification"],len(report["comparisons"]),flush=True)
    return 0 if report["qualification"]=="PASS_STATIC_ABI" else 2

class Controls(unittest.TestCase):
    def test_dynamic(self):
        self.assertEqual(dynamic(" 0x1 (NEEDED) Shared library: [libx.so.0]\n 0xe (SONAME) Library soname: [liby.so.0]\n"),({"libx.so.0"},"liby.so.0"))
    def test_ambiguous_soname(self):
        with self.assertRaises(ValueError):dynamic("(SONAME) Library soname: [x]\n(SONAME) Library soname: [y]")
    def test_bad_name(self):
        with self.assertRaises(ValueError):dynamic("(NEEDED) Shared library: [../x]")
    def test_missing_value(self):
        with self.assertRaises(ValueError):dynamic("(NEEDED) broken")
    def test_symbols(self):
        raw=" 0: 0 0 NOTYPE LOCAL DEFAULT UND\n 1: 0 0 FUNC GLOBAL DEFAULT UND call@V1 (2)\n 2: 10 5 FUNC GLOBAL DEFAULT 2 function@@V2\n 3: 20 2 OBJECT WEAK PROTECTED 3 state\n 4: 30 3 FUNC GLOBAL HIDDEN 4 hidden\n 5: 50 5 FUNC LOCAL DEFAULT 2 local\n"
        self.assertEqual(symbols(raw),({"call"},{"function","state"},{"function"},6,0))
    def test_version_normalized(self):
        self.assertEqual(symbols("1: 1 1 FUNC GLOBAL DEFAULT 2 f@A\n2: 1 1 FUNC GLOBAL DEFAULT 2 f@@B")[1],{"f"})
    def test_overlap(self):self.assertEqual(overlap({"a","b"},{"b","c"}),{"a":2,"b":2,"common":1,"union":3,"jaccardBasisPoints":3333})
    def test_empty_overlap(self):self.assertIsNone(overlap(set(),set())["jaccardBasisPoints"])
    def test_real_native_elf(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);src=root/"fixture.c";dst=root/"fixture.so"
            src.write_text("extern int external(int); int public_example(int x) { return external(x); }\n")
            subprocess.run(["cc","-shared","-fPIC","-Wl,-soname,fixture.so.1",str(src),"-o",str(dst)],check=True,capture_output=True,timeout=20)
            needed,soname=dynamic(metadata(dst,"-d"))
            imports,exports,functions,rows,skipped=symbols(metadata(dst,"--dyn-syms"))
            self.assertEqual(soname,"fixture.so.1")
            self.assertIn("external",imports)
            self.assertIn("public_example",exports&functions)
            self.assertGreater(rows,0)
if __name__=="__main__":
    if sys.argv[1]=="selftest":unittest.main(argv=[sys.argv[0]],verbosity=2)
    else:raise SystemExit(main(P(sys.argv[1]),P(sys.argv[2])))
