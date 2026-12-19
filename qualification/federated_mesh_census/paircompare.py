#!/usr/bin/env python3
"""Compare exact name sets and symbol-version labels within pinned public ELFs.

Only aggregate counts leave disposable scratch. This is not a loader, calling
ABI, runtime, control-flow or protocol qualification. No vendor execution.
"""
import json,os,pathlib,re,subprocess,sys,tempfile,unittest
from abi import PINS,metadata,symbols,inventory,overlap,MAX_SYMBOLS
from census import TARGETS,extract,digest

P=pathlib.Path
PAIRS=(("meshd","libmeshd.so.0"),("meshd","libmesh_shared.so.0"),
       ("meshd","libavmuspmesh.so.1.0.0"),("libmeshd.so.0","libavmuspmesh.so.1.0.0"),
       ("libmeshd.so.0","libmesh_shared.so.0"))
FOCUS=sorted({n for pair in PAIRS for n in pair})
NAME=re.compile(r"^([A-Za-z0-9_.$+-]{1,512})(?:(@@?)([A-Za-z0-9_.$+-]{1,512}))?$")

def labels(raw):
    imports={};functions={};skipped=0;rows=0
    for line in raw.splitlines():
        f=line.split(maxsplit=7)
        if not f or not re.fullmatch(r"\d+:",f[0]):continue
        rows+=1
        if rows>MAX_SYMBOLS:raise ValueError("symbol budget")
        if len(f)!=8:continue
        _,value,size,kind,bind,vis,ndx,raw_name=f
        if bind not in ("GLOBAL","WEAK","UNIQUE"):continue
        if ndx!="UND" and (vis not in ("DEFAULT","PROTECTED") or kind not in ("FUNC","IFUNC")):continue
        token=raw_name.split()[0]
        m=NAME.fullmatch(token)
        if not m:skipped+=1;continue
        name,mark,version=m.groups()
        if ndx=="UND":
            if mark=="@@":raise ValueError("unexpected default import")
            imports.setdefault(name,set()).add(version or "")
        else:functions.setdefault(name,set()).add((version or "",mark=="@@"))
    return imports,functions,skipped

def compatible(version,exports):
    if version:return any(v==version for v,default in exports)
    return any(not v or default for v,default in exports)

def focus_pair(a,b):
    names=a["imports"]&b["functions"]
    imp=a["importLabels"];exp=b["functionLabels"]
    covered={n for n in names if n in imp and n in exp}
    good={n for n in covered if all(compatible(v,exp[n]) for v in imp[n])}
    versioned={n for n in covered if any(imp[n])}
    return names,{"candidateNames":len(names),"coveredByLabelParser":len(covered),
                  "allImportLabelsCompatibleNames":len(good),
                  "unversionedOrDefaultRuleNames":len(covered-versioned),
                  "explicitImportVersionNames":len(versioned),
                  "labelMismatchNames":len(covered-good),
                  "unclassifiedNames":len(names-covered)}

def acquire(target,root,donor):
    version,url,size,pin,source=TARGETS[target]
    sys.path.insert(0,str(donor/"scripts"))
    from fritz_qemu_user_probe import acquire_exact
    image=root/"image"
    identity=acquire_exact(image,url=url,expected_size=size,expected_sha256=pin)
    cohort,prior=inventory(extract(image,root),target)
    if digest(image)!=pin:raise ValueError("image drift")
    for name in FOCUS:
        d=cohort[name]
        imp,exp,skip=labels(metadata(d["path"],"--dyn-syms"))
        d.update(importLabels=imp,functionLabels=exp,labelSkipped=skip)
    result={pair:focus_pair(cohort[pair[0]],cohort[pair[1]]) for pair in PAIRS}
    return result,{"imageIdentity":identity,"sourceClass":source,"version":version,
                   "componentPinsMatched":len(cohort),
                   "labelParserSkipped":sum(cohort[n]["labelSkipped"] for n in FOCUS)}

def main(out,donor):
    report=dict(schema="public.cross-target-interface-comparison/v1",status="NOT_QUALIFIED",
                vendorExecuted=False,actualBindingsVerified=False,callingAbiVerified=False,
                signatureVerified=False,privateCustody=False,semanticEquivalenceProven=False,
                targets={},comparisons={})
    exact={}
    if os.geteuid()==0:raise ValueError("unprivileged inspection required")
    with tempfile.TemporaryDirectory(prefix="pair-comparison-") as tmp:
        for target in ("7590","3000"):
            root=P(tmp)/target;root.mkdir()
            try:
                exact[target],report["targets"][target]=acquire(target,root,donor)
                print("PAIR_TARGET",target,"PASS",report["targets"][target]["componentPinsMatched"],flush=True)
            except Exception as e:
                report["targets"][target]={"status":"NOT_QUALIFIED","errorClass":type(e).__name__}
                print("PAIR_TARGET",target,"NOT_QUALIFIED",type(e).__name__,flush=True)
        if len(exact)==2:
            for pair in PAIRS:
                (a,af),(b,bf)=(exact[t][pair] for t in ("7590","3000"))
                report["comparisons"][" -> ".join(pair)]={"nameOverlap":overlap(a,b),
                    "7590":af,"3000":bf,"claim":"LEXICAL_AND_VERSION_LABEL_ONLY"}
            report["status"]="PASS_STATIC_COMPARISON"
    out.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    for name,row in report["comparisons"].items():print("PAIR_COMPARISON",name,json.dumps(row,sort_keys=True),flush=True)
    print("PAIR_VERDICT",report["status"],len(report["comparisons"]),flush=True)
    return 0 if report["status"]=="PASS_STATIC_COMPARISON" else 2

class Controls(unittest.TestCase):
    def test_equal_counts_are_not_equal_sets(self):
        r=overlap({"a","b"},{"b","c"})
        self.assertEqual((r["a"],r["b"],r["common"]),(2,2,1))
    def test_labels_and_visibility(self):
        raw="1: 0 0 FUNC GLOBAL DEFAULT UND f@V1 (2)\n2: 1 4 FUNC GLOBAL DEFAULT 2 f@@V2\n3: 1 4 FUNC GLOBAL DEFAULT 2 f@V1\n4: 1 4 FUNC GLOBAL HIDDEN 2 hidden\n5: 1 4 OBJECT GLOBAL DEFAULT 2 data\n6: 0 0 NOTYPE WEAK DEFAULT UND plain\n"
        i,e,s=labels(raw)
        self.assertEqual(i,{"f":{"V1"},"plain":{""}})
        self.assertEqual(e,{"f":{("V1",False),("V2",True)}})
        self.assertEqual(s,0)
    def test_version_rules(self):
        self.assertTrue(compatible("A",{("A",False)}))
        self.assertFalse(compatible("B",{("A",True)}))
        self.assertTrue(compatible("",{("A",True)}))
        self.assertFalse(compatible("",{("A",False)}))
        self.assertTrue(compatible("",{("",False)}))
    def test_multiple_import_labels_and_missing(self):
        a={"imports":{"f","g"},"importLabels":{"f":{"A","B"}}}
        b={"functions":{"f","g"},"functionLabels":{"f":{("A",True)}}}
        n,r=focus_pair(a,b)
        self.assertEqual(n,{"f","g"})
        self.assertEqual((r["labelMismatchNames"],r["unclassifiedNames"]),(1,1))
        self.assertNotIn('"f"',json.dumps(r))
    def test_compiled_versioned_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d)
            (root/"provider.c").write_text("int fixture_func(void){return 1;}\n")
            (root/"provider.map").write_text("FIXTURE_1 { global: fixture_func; local: *; };\n")
            (root/"consumer.c").write_text("extern int fixture_func(void); int use_fixture(void){return fixture_func();}\n")
            for cmd in (["cc","-shared","-fPIC","-Wl,--version-script=provider.map","provider.c","-o","libprovider.so"],
                        ["cc","-shared","-fPIC","consumer.c","-L.","-lprovider","-o","libconsumer.so"]):
                subprocess.run(cmd,cwd=root,check=True,capture_output=True,timeout=30)
            def component(path):
                raw=metadata(path,"--dyn-syms")
                i,e,f,_,_=symbols(raw);il,fl,_=labels(raw)
                return {"imports":i,"functions":f,"importLabels":il,"functionLabels":fl}
            n,r=focus_pair(component(root/"libconsumer.so"),component(root/"libprovider.so"))
            self.assertEqual(len(n),1)
            self.assertEqual(r["explicitImportVersionNames"],1)
            self.assertEqual(r["allImportLabelsCompatibleNames"],1)
            self.assertNotIn("fixture_func",json.dumps(r))

if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:unittest.main(argv=[sys.argv[0]])
    else:sys.exit(main(P(sys.argv[1]),P(sys.argv[2])))
