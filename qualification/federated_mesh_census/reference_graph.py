#!/usr/bin/env python3
"""Static graph screen of exact prior public reference candidates.

Ordinary unit fragments and a bounded DT_NEEDED model only. No vendor execution,
raw source, endpoint, path, symbol, environment, or inferred owner is emitted.
"""
import collections,json,os,pathlib,stat,subprocess,sys,tempfile,unittest
from census import TARGETS,extract,digest,MAX_ENTRIES,MAX_FILE
from abi import PINS,metadata,symbols
from loader import Audit,elf_identity,machine_matches,contained_regular,index_root,UNIT_PINS,MAX_OBJECTS,MAX_EDGES
from owner_reference import EXCLUDED,UNIT_LIMIT,unit_facts

P=pathlib.Path
CANDIDATE_PINS={
    "3000": [
        "76bcc2849289b486b8a623048f460263899b93f64e5aceb7840e7d8f026e26f9",
        "9dd03d72bbc82c0852992b5a25032c419597798083e6cf882040da0d9a7fc80c",
        "d2be0ac51978465d038e10e4f43599a858d8b5cf82f2bff1c67f0c370bda79d5",
        "d5c197cf8ceb577b38f2f7934dc44eeb104e29cbab3047ee6b0c46a22ae0c7fb",
        "dfdc2ebdb3fae6daea9364871d03af02562b67882fc257013dfba36296f2646f",
        "e4866d99f11e8e2fc04545139b294832b8eb33edf791d664203de540d21c03b8",
        "ec7478e1328e8018df7e5254224df8d973ee2645870e5c5cbbfa1678ff19a395",
        "ff140d228488049782a1d23dfbfa2c0a571158ae0dda7d822a7065de7954a597"
    ],
    "7590": [
        "351582c773098045282580c8d22d13db50a7e96dd2c472bb725c9d342ec9f739",
        "3d46f10cab639b1a2e247dd591e0b93b24cd1aa5bf0c5c3c39aa3ac5f2b26b24",
        "b532b066bc82b0fe4398bfc54075ccbaa08493c0b8df7b2dc403a18ecfd0846b",
        "c23f8e04fc67d89970d9de30ab370e9b0c1d7cdf5a470a60b4808f3c2c42bd26",
        "d3c25902ccd1d387d18ab18a9ac4b5239ac0d181c73f72a44c696cedbd9c58ca",
        "fa16eace25818b65f728cc9a783d9fbb20feaee78e60f9410d95853f8852a88c"
    ]
}
MAX_GLOBAL_OBJECTS=768
MAX_UNIT_STARTS=128
MAX_UNIT_FRAGMENTS=256
MAX_STOCK_ELF_BYTES=512*1024*1024
API_GROUPS={
    "socketCreate":{"socket","socketpair"},
    "bindListen":{"bind","listen","accept","accept4"},
    "connect":{"connect"},
    "sendReceive":{"send","recv","sendto","recvfrom","sendmsg","recvmsg","recvmmsg","sendmmsg"},
    "poll":{"select","poll","ppoll","epoll_create","epoll_create1","epoll_ctl","epoll_wait"},
    "dynamicLoad":{"dlopen","dlsym","dlclose"},
}

def stock_inputs(root,expected_pins):
    eligible=set();hits=collections.defaultdict(set);units=collections.defaultdict(list);counts=collections.Counter()
    rootdev=root.stat().st_dev
    def err(_):counts["walkErrors"]+=1
    for folder,dirs,files in os.walk(root,followlinks=False,onerror=err):
        base=P(folder); keep=[]
        for name in sorted(dirs):
            q=base/name
            if (base==root and name in EXCLUDED) or q.is_symlink():continue
            if q.lstat().st_dev!=rootdev:
                counts["mountSkipped"]+=1;continue
            keep.append(name)
        dirs[:]=keep
        for name in sorted(files):
            counts["entries"]+=1
            if counts["entries"]>MAX_ENTRIES:raise ValueError("entry budget")
            q=base/name;st=q.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_dev!=rootdev:continue
            if name.endswith((".service",".socket")):
                counts["unitFragments"]+=1
                if counts["unitFragments"]>MAX_UNIT_FRAGMENTS:raise ValueError("unit budget")
                if st.st_size>UNIT_LIMIT:
                    counts["unitByteRefused"]+=1;continue
                data=q.read_bytes()
                if len(data)!=st.st_size:raise ValueError("read drift")
                exe,_,parsed=unit_facts(root,data,set())
                if not parsed:counts["unsupportedUnitFragments"]+=1
                elif exe is not None:units[exe].append(digest(q))
                else:counts["unitNoResolvedExecStart"]+=1
            with q.open("rb") as f:magic=f.read(4)
            if magic!=b"\x7fELF":continue
            if st.st_size>MAX_FILE or counts["elfBytes"]+st.st_size>MAX_STOCK_ELF_BYTES:
                counts["elfBudgetSkipped"]+=1;continue
            counts["elfBytes"]+=st.st_size;counts["elfObjects"]+=1
            eligible.add(q); h=digest(q)
            if h in expected_pins:hits[h].add(q)
    if set(hits)!=set(expected_pins):raise ValueError("candidate pin absent")
    if len(units)>MAX_UNIT_STARTS:raise ValueError("unit starts budget")
    return eligible,hits,units,counts

class Model:
    def __init__(self,root,expected,eligible):
        self.root=root;self.expected=expected;self.eligible=eligible;self.cache={};self.lookups={}
    def info(self,p):
        if p not in self.eligible:raise ValueError("object outside scan")
        if p not in self.cache:
            if len(self.cache)>=MAX_GLOBAL_OBJECTS:raise ValueError("global object budget")
            self.cache[p]=Audit(self.root,self.expected).info(p)
        return self.cache[p]
    def lookup(self,name,paths):
        key=(name,tuple(paths))
        if key not in self.lookups:
            if len(self.lookups)>=MAX_EDGES*4:raise ValueError("global lookup budget")
            self.lookups[key]=Audit(self.root,self.expected).lookup(name,paths)
        return self.lookups[key]
    def walk(self,start):
        distances={start:0};todo=collections.deque([start]);states=collections.Counter()
        unsupported=0
        while todo:
            p=todo.popleft()
            try:d=self.info(p)
            except (OSError,ValueError,subprocess.SubprocessError):
                states["METADATA_REFUSED"]+=1;continue
            unsupported+=d["unsupported"]+len(set(d["needs"])-d["needed"])
            for name in sorted(d["needed"]):
                if sum(states.values())>=MAX_EDGES:
                    return distances,{"EDGE_BUDGET":1,**states},False
                dep,_,status,_=self.lookup(name,d["paths"])
                if dep is not None:
                    try:
                        obj=self.info(dep)
                        if not d["needs"].get(name,set())<=obj["defs"]:status="VERSION_UNSATISFIED"
                    except (OSError,ValueError,subprocess.SubprocessError):status="METADATA_REFUSED"
                states[status]+=1
                # A partially resolved or version-incompatible edge is not an admitted path.
                if status=="FOUND" and dep is not None and dep not in distances:
                    if len(distances)>=MAX_OBJECTS:return distances,{"OBJECT_BUDGET":1,**states},False
                    distances[dep]=distances[p]+1;todo.append(dep)
        return distances,dict(states),not unsupported and not (set(states)-{"FOUND"})

def attribution(root,expected,pins):
    eligible,hits,units,counts=stock_inputs(root,pins)
    model=Model(root,expected,eligible);rows={};graph=collections.Counter()
    for h,paths in sorted(hits.items()):
        kinds=collections.Counter();profiles=[]
        for p in sorted(paths):
            hdr=elf_identity(p)
            if not machine_matches(hdr,expected):raise ValueError("candidate ABI mismatch")
            kinds[str(hdr["type"])]+=1
            try:
                needed=metadata(p,"-d");imports,exports,functions,srows,skipped=symbols(metadata(p,"--dyn-syms"))
                profiles.append({"status":"STATIC_SYMBOL_COUNTS","importCount":len(imports),"exportCount":len(exports),
                    "functionExportCount":len(functions),"skippedSymbolNames":skipped,
                    "apiReferenceCounts":{k:len(imports&v) for k,v in API_GROUPS.items()},
                    "hasNeeded": "(NEEDED)" in needed})
            except (OSError,ValueError,subprocess.SubprocessError):
                profiles.append({"status":"SYMBOLS_UNCLASSIFIED"})
        rows[h]={"sourceSha256":h,"regularInstances":len(paths),"elfTypeCounts":dict(kinds),
                 "profiles":profiles,"associations":[]}
    for entry,unit_hashes in sorted(units.items()):
        if entry not in eligible:
            graph["nonElfOrExcludedEntrypoints"]+=1;continue
        header=elf_identity(entry)
        if not machine_matches(header,expected) or header["type"] not in (2,3):
            graph["unsupportedElfEntrypoints"]+=1;continue
        try:distances,states,complete=model.walk(entry)
        except (OSError,ValueError,subprocess.SubprocessError):
            graph["unclassifiedGraphs"]+=1;continue
        graph["completeModeledGraphs" if complete else "partialModeledGraphs"]+=1
        graph["modeledEdgeObservations"]+=sum(states.values())
        entry_hash=digest(entry)
        for h,paths in hits.items():
            ds=[distances[q] for q in paths if q in distances]
            if ds:
                rows[h]["associations"].append({"entrySha256":entry_hash,"unitSha256":sorted(set(unit_hashes)),
                    "minimumDepth":min(ds),"closureCompleteInModel":complete})
    for h,paths in hits.items():
        if any(digest(q)!=h for q in paths):raise ValueError("candidate drift")
    return {"claim":"STATIC_UNIT_TO_REFERENCE_GRAPH_LEADS","candidateCount":len(rows),
        "candidates":list(rows.values()),"coverage":dict(counts),"graph":dict(graph),
        "metadataCacheObjects":len(model.cache),"lookupCacheEntries":len(model.lookups),
        "candidatePinsUnchanged":True,"endpointOwnerVerified":False,"serviceReadyVerified":False,
        "unitActivationResolved":False,"actualLoaderResolution":False,
        "absenceProven":False,"dynamicLoadingModeled":False}

def run(target,out,donor):
    version,url,size,pin,source=TARGETS[target];idx=0 if target=="7590" else 1
    r={"schema":"public.stock-reference-graph/v1","target":target,"status":"NOT_QUALIFIED",
       "sourceClass":source,"imagePin":pin,"nativeMesh":False,"vendorExecuted":False,"signatureVerified":False}
    stage="admission"
    try:
        if os.geteuid()==0:raise ValueError("unprivileged required")
        sys.path.insert(0,str(donor/"scripts"))
        from fritz_qemu_user_probe import acquire_exact
        with tempfile.TemporaryDirectory(prefix="reference-graph-") as d:
            tmp=P(d);image=tmp/"image";stage="acquisition"
            r["imageIdentity"]=acquire_exact(image,url=url,expected_size=size,expected_sha256=pin)
            stage="extraction";choices=[]
            for root in extract(image,tmp):
                names,_=index_root(root)
                if all(len(names[k])==1 for k in [*PINS,*UNIT_PINS]):choices.append((root,names))
            if len(choices)!=1:raise ValueError("root cardinality")
            root,names=choices[0]
            if any(digest(names[k][0])!=v[idx] for k,v in PINS.items()) or any(digest(names[k][0])!=v for k,v in UNIT_PINS.items()):
                raise ValueError("component pin")
            stage="attribution";expected=elf_identity(names["meshd"][0])
            r["attribution"]=attribution(root,expected,set(CANDIDATE_PINS[target]))
            stage="integrity";r["stockImageUnchanged"]=digest(image)==pin
            r["selectedComponentsUnchanged"]=all(digest(names[k][0])==v[idx] for k,v in PINS.items())
            if not r["stockImageUnchanged"] or not r["selectedComponentsUnchanged"]:raise ValueError("stock drift")
            r["status"]="OBSERVED_STATIC_GRAPH"
    except Exception as e:r.update(errorClass=type(e).__name__,failureStage=stage)
    out.write_text(json.dumps(r,sort_keys=True,indent=2)+"\n")
    print("GRAPH_RECEIPT",json.dumps(r,sort_keys=True),flush=True)
    return 0 if r["status"]=="OBSERVED_STATIC_GRAPH" else 2

class Controls(unittest.TestCase):
    def build(self,root):
        for folder in ("lib","bin","etc","usr","usr/lib"):(root/folder).mkdir()
        src=root/"leaf.c";src.write_text("int leaf(void){return 1;}\n")
        leaf=root/"lib/libleaf.so"
        subprocess.run(["cc","-nostdlib","-shared","-fPIC","-Wl,-soname,libleaf.so","-o",str(leaf),str(src)],check=True,capture_output=True,timeout=20)
        src.write_text("extern int leaf(void); int middle(void){return leaf();}\n")
        mid=root/"lib/libmiddle.so"
        subprocess.run(["cc","-nostdlib","-shared","-fPIC","-Wl,-soname,libmiddle.so","-o",str(mid),str(src),"-L"+str(root/"lib"),"-lleaf"],check=True,capture_output=True,timeout=20)
        src.write_text("extern int middle(void); int entry(void){return middle();}\n")
        entry=root/"bin/entry"
        subprocess.run(["cc","-nostdlib","-shared","-fPIC","-o",str(entry),str(src),"-L"+str(root/"lib"),"-lmiddle"],check=True,capture_output=True,timeout=20)
        src.unlink();(root/"etc/test.service").write_text("[Service]\nExecStart=/bin/entry\n")
        return leaf,mid,entry
    def test_actual_compiled_transitive(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);leaf,mid,entry=self.build(root)
            r=attribution(root,elf_identity(entry),{digest(leaf),digest(mid)})
            by={x["sourceSha256"]:x for x in r["candidates"]}
            self.assertEqual(by[digest(leaf)]["associations"][0]["minimumDepth"],2)
            self.assertEqual(by[digest(mid)]["associations"][0]["minimumDepth"],1)
            self.assertTrue(by[digest(leaf)]["associations"][0]["closureCompleteInModel"])
            self.assertFalse(r["endpointOwnerVerified"])
            self.assertNotIn("/bin/",json.dumps(r));self.assertNotIn("libleaf",json.dumps(r))
    def test_actual_missing_edge(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);leaf,mid,entry=self.build(root);leaf.rename(root/"lib/unreferenced")
            r=attribution(root,elf_identity(entry),{digest(mid)})
            self.assertEqual(r["graph"]["partialModeledGraphs"],1)
            self.assertFalse(r["candidates"][0]["associations"][0]["closureCompleteInModel"])
    def test_missing_pin_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):stock_inputs(P(d),{"0"*64})
    def test_excluded_runtime(self):
        with tempfile.TemporaryDirectory() as d:
            root=P(d);leaf,mid,entry=self.build(root)
            (root/"var").mkdir();leaf.rename(root/"var/leaf")
            with self.assertRaises(ValueError):stock_inputs(root,{digest(root/"var/leaf")})

if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:unittest.main(argv=[sys.argv[0]])
    else:sys.exit(run(sys.argv[1],P(sys.argv[2]),P(sys.argv[3])))
