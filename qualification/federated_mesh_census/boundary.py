#!/usr/bin/env python3
"""Aggregate cross-component lexical reference candidates, never actual bindings.

Do not expose input-derived symbol names or infer runtime resolution from a
DT_NEEDED edge. Normalization intentionally ignores symbol versions.
"""
import json,pathlib,subprocess,sys,tempfile,unittest
from abi import metadata,dynamic,symbols

FOCUS=("meshd","libmeshd.so.0","libavmuspmesh.so.1.0.0","libmesh_shared.so.0")


def component(path):
    needed,soname=dynamic(metadata(path,"-d"))
    imports,exports,functions,rows,skipped=symbols(metadata(path,"--dyn-syms"))
    return {"needed":needed,"soname":soname,"imports":imports,
            "exports":exports,"functions":functions,"skipped":skipped}


def pair(cohort,consumer,provider):
    if consumer==provider:raise ValueError("self edge")
    a,b=cohort[consumer],cohort[provider]
    if not b["functions"]<=b["exports"]:raise ValueError("invalid function set")
    aliases={provider,b["soname"]}-{None}
    refs=a["imports"]&b["exports"]
    funcs=refs&b["functions"]
    other=set().union(*(v["exports"] for k,v in cohort.items() if k not in (consumer,provider)))
    competing=refs&other
    return {"directNeeded":bool(a["needed"]&aliases),
            "consumerImports":len(a["imports"]),"providerFunctionExports":len(b["functions"]),
            "candidateExportNames":len(refs),"candidateFunctionNames":len(funcs),
            "candidateNonFunctionNames":len(refs-funcs),
            "candidateNamesWithOtherSelectedProvider":len(competing),
            "candidateFunctionNamesUniqueWithinSelectedCohort":len(funcs-other),
            "claim":"LEXICAL_CANDIDATES_ONLY"}


def boundary_facts(paths):
    if not set(FOCUS)<=set(paths):raise ValueError("missing focus")
    if len(paths)>16:raise ValueError("cohort budget")
    cohort={k:component(p) for k,p in paths.items()}
    return {"pairs":{a:{b:pair(cohort,a,b) for b in FOCUS if b!=a} for a in FOCUS},
            "cohortSize":len(cohort),"skippedSymbolNames":sum(v["skipped"] for v in cohort.values()),
            "claim":"LEXICAL_CANDIDATES_ONLY","actualBindingsVerified":False,
            "symbolVersionsCompared":False,"outsideCohortExcluded":False}


class Controls(unittest.TestCase):
    @staticmethod
    def fixture(needed=(),soname=None,imports=(),exports=(),functions=()):
        return dict(needed=set(needed),soname=soname,imports=set(imports),exports=set(exports),functions=set(functions))
    def test_direct_and_ambiguous(self):
        c={"a":self.fixture(["libb.so.1"],imports=["f","g","data","unresolved"]),
           "b":self.fixture(soname="libb.so.1",exports=["f","g","data"],functions=["f","g"]),
           "c":self.fixture(exports=["g","data"],functions=["g"])}
        r=pair(c,"a","b")
        self.assertTrue(r["directNeeded"]);self.assertEqual(r["candidateExportNames"],3)
        self.assertEqual(r["candidateFunctionNames"],2);self.assertEqual(r["candidateNonFunctionNames"],1)
        self.assertEqual(r["candidateNamesWithOtherSelectedProvider"],2)
        self.assertEqual(r["candidateFunctionNamesUniqueWithinSelectedCohort"],1)
        self.assertNotIn('"unresolved"',json.dumps(r))
    def test_matching_name_without_direct_dependency(self):
        c={"a":self.fixture(imports=["f"]),"b":self.fixture(exports=["f"],functions=["f"])}
        r=pair(c,"a","b")
        self.assertFalse(r["directNeeded"]);self.assertEqual(r["candidateFunctionNames"],1)
    def test_zero_candidate_despite_needed(self):
        c={"a":self.fixture(["b"],imports=["other"]),"b":self.fixture(exports=["f"],functions=["f"])}
        r=pair(c,"a","b")
        self.assertTrue(r["directNeeded"]);self.assertEqual(r["candidateFunctionNames"],0)
    def test_invalid_cohort(self):
        with self.assertRaises(ValueError):boundary_facts({})
        with self.assertRaises(ValueError):pair({"a":self.fixture()},"a","a")
        with self.assertRaises(ValueError):pair({"a":self.fixture(),"b":self.fixture(functions=["not_exported"])},"a","b")
    def test_compiled_direct_dependency(self):
        with tempfile.TemporaryDirectory() as d:
            root=pathlib.Path(d)
            (root/"provider.c").write_text("int fixture_data=2; int fixture_function(void){return fixture_data;}\n")
            (root/"consumer.c").write_text("extern int fixture_data; extern int fixture_function(void); int fixture_use(void){return fixture_function()+fixture_data;}\n")
            for cmd in (["cc","-shared","-fPIC","-Wl,-soname,libprovider.so.1","provider.c","-o","libprovider.so"],
                        ["cc","-shared","-fPIC","consumer.c","-L.","-lprovider","-o","libconsumer.so"]):
                subprocess.run(cmd,cwd=root,check=True,capture_output=True,timeout=30)
            c={"consumer":component(root/"libconsumer.so"),"provider":component(root/"libprovider.so")}
            r=pair(c,"consumer","provider")
            self.assertTrue(r["directNeeded"])
            self.assertEqual(r["candidateExportNames"],2);self.assertEqual(r["candidateFunctionNames"],1)
            self.assertEqual(r["candidateNonFunctionNames"],1);self.assertEqual(r["candidateFunctionNamesUniqueWithinSelectedCohort"],1)
            self.assertNotIn("fixture_function",json.dumps(r))


if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:unittest.main(argv=[sys.argv[0]])
    else:sys.exit(2)
