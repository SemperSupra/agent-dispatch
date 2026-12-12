#!/usr/bin/env python3
"""Static guest-root dependency admission; no ldd, daemon, or vendor code execution.

Fixed search model only: object's RUNPATH or RPATH ($ORIGIN permitted), then
/lib and /usr/lib. No cache, environment, inherited RPATH, dlopen or relocation
semantics are asserted. Only aggregate observations leave scratch.
"""
import collections,json,os,pathlib,re,shlex,stat,struct,subprocess,sys,tempfile,unittest
from census import TARGETS,extract,elf,digest,MAX_ENTRIES,MAX_FILE
from abi import PINS,metadata,dynamic
from primitives import primitive_facts
from boundary import boundary_facts
P=pathlib.Path
MAX_OBJECTS=256
MAX_EDGES=4096
MAX_SYMLINKS=40
UNIT_PINS={
 "meshd.service":"8b4dbe37e6934129d9c1740965d5ac1d02f85ee7464be8e5e168d1a9a71fb1bc",
 "meshd_config.service":"139eb2f5ca6973d971767de26812d85186975209c07aca2b25e7f86cb6e3a253"}
SAFE_NAME=re.compile(r"^[A-Za-z0-9_.$+@-]{1,512}$")

class BoundaryError(ValueError):pass

def resolve_guest(root,name):
    """Walk guest paths component by component; never follow an OS symlink."""
    if not name.startswith("/") or "\0" in name or len(name)>4096:
        raise BoundaryError("invalid guest path")
    pending=collections.deque(name.split("/"));parts=[];links=0;steps=0
    while pending:
        steps+=1
        if steps>1024:raise BoundaryError("path budget")
        item=pending.popleft()
        if item in ("","."):continue
        if item=="..":
            if not parts:raise BoundaryError("root traversal")
            parts.pop();continue
        path=root.joinpath(*parts,item)
        mode=path.lstat().st_mode
        if stat.S_ISLNK(mode):
            links+=1
            if links>MAX_SYMLINKS:raise BoundaryError("symlink budget")
            target=os.readlink(path)
            if target.startswith("/"):parts=[]
            pending.extendleft(reversed(target.split("/")))
            continue
        if pending and any(x not in ("",".") for x in pending) and not stat.S_ISDIR(mode):
            raise BoundaryError("non-directory parent")
        parts.append(item)
    return root.joinpath(*parts),links

def contained_regular(root,guest):
    path,n=resolve_guest(root,guest)
    if not stat.S_ISREG(path.lstat().st_mode):raise BoundaryError("not a regular file")
    return path,n

def elf_identity(path):
    if path.stat().st_size>MAX_FILE:raise BoundaryError("object byte budget")
    with path.open("rb") as f:b=f.read(20)
    h=elf(b)
    if not h:return None
    h["type"]=struct.unpack_from(("<" if b[5]==1 else ">")+"H",b,16)[0]
    return h

def machine_matches(a,b):
    return bool(a and b and all(a[k]==b[k] for k in ("class","endian","machine")))

def search_paths(raw,guest_path):
    tags={}
    for line in raw.splitlines():
        if "(RUNPATH)" in line or "(RPATH)" in line:
            m=re.search(r"\((RUNPATH|RPATH)\)\s+[^[]*\[([^\]]*)\]\s*$",line)
            if not m or m[1] in tags:raise BoundaryError("search path shape")
            tags[m[1]]=m[2]
    selected=tags.get("RUNPATH",tags.get("RPATH"))
    paths=[];unsupported=0
    if selected is not None:
        origin=str(P(guest_path).parent)
        for part in selected.split(":"):
            part=part.replace("${ORIGIN}",origin).replace("$ORIGIN",origin)
            if not part.startswith("/") or "$" in part or len(part)>4096:
                unsupported+=1;continue
            if part not in paths:paths.append(part)
    for p in ("/lib","/usr/lib"):
        if p not in paths:paths.append(p)
    return paths,unsupported

def version_info(raw):
    section=None;provider=None;needs={};defs=set()
    for line in raw.splitlines():
        if line.startswith("Version needs section"):section="need";provider=None
        elif line.startswith("Version definition section"):section="def"
        elif line.startswith("Version symbols section"):section=None
        elif section=="need":
            m=re.search(r"\bFile:\s+(\S+)\s+Cnt:\s+(\d+)",line)
            if m:
                provider=m[1]
                if not SAFE_NAME.fullmatch(provider):raise BoundaryError("version provider shape")
                needs.setdefault(provider,set())
            elif "Name:" in line:
                m=re.search(r"\bName:\s+(\S+)\s+Flags:",line)
                if not m or provider is None or not SAFE_NAME.fullmatch(m[1]):
                    raise BoundaryError("version need shape")
                needs[provider].add(m[1])
        elif section=="def" and "Name:" in line and "Index:" in line:
            m=re.search(r"\bName:\s+(\S+)",line)
            if not m or not SAFE_NAME.fullmatch(m[1]):raise BoundaryError("version definition shape")
            defs.add(m[1])
    return needs,defs

def interpreter(raw):
    matches=re.findall(r"Requesting program interpreter:\s*([^\]]+)\]",raw)
    if not matches:return None
    if len(matches)!=1 or not matches[0].startswith("/"):raise BoundaryError("interpreter shape")
    return matches[0]

def index_root(root):
    named={k:[] for k in [*PINS,*UNIT_PINS]};entries=0
    for folder,dirs,files in os.walk(root,followlinks=False):
        dirs[:]=sorted(n for n in dirs if not (P(folder)/n).is_symlink())
        for name in sorted(files):
            entries+=1
            if entries>MAX_ENTRIES:raise BoundaryError("entry budget")
            path=P(folder)/name
            if name in named and not path.is_symlink() and path.is_file():
                named[name].append(path)
    return named,entries

def guest_name(root,path):
    return "/"+path.relative_to(root).as_posix()

class Audit:
    def __init__(self,root,expected):
        self.root=root;self.expected=expected;self.cache={}
    def info(self,path):
        if path not in self.cache:
            if len(self.cache)>=MAX_OBJECTS:raise BoundaryError("object budget")
            header=elf_identity(path)
            if not machine_matches(header,self.expected) or header["type"] not in (2,3):
                raise BoundaryError("ELF identity mismatch")
            raw=metadata(path,"-d")
            needed,soname=dynamic(raw)
            needs,defs=version_info(metadata(path,"-V"))
            if "(VERNEED)" in raw and not needs:raise BoundaryError("unparsed version needs")
            if "(VERDEF)" in raw and not defs:raise BoundaryError("unparsed version definitions")
            paths,unsupported=search_paths(raw,guest_name(self.root,path))
            self.cache[path]=dict(needed=needed,soname=soname,needs=needs,defs=defs,
                paths=paths,unsupported=unsupported,header=header)
        return self.cache[path]
    def lookup(self,name,paths):
        if not SAFE_NAME.fullmatch(name):return None,False,"UNSUPPORTED_NAME",0
        matches={};refused=0
        for directory in paths:
            try:
                p,links=contained_regular(self.root,directory.rstrip("/")+"/"+name)
            except FileNotFoundError:continue
            except (OSError,BoundaryError):
                refused+=1;continue
            matches[p]=max(links,matches.get(p,0))
        if refused:return None,False,"PATH_UNCERTAIN",len(matches)
        if not matches:return None,False,"NOT_FOUND_IN_MODEL",0
        if len(matches)>1:return None,False,"AMBIGUOUS_MODEL",len(matches)
        path,links=next(iter(matches.items()))
        try:header=elf_identity(path)
        except (OSError,BoundaryError):return None,False,"ELF_UNCERTAIN",1
        if not machine_matches(header,self.expected) or header["type"]!=3:
            return None,False,"WRONG_ELF",1
        return path,links>0,"FOUND",1
    def closure(self,start):
        todo=collections.deque([start]);scheduled={start};seen=set();edges=collections.Counter()
        counts=collections.Counter();direct=collections.Counter();version_edges=0
        for _ in range(MAX_OBJECTS+1):
            if not todo:break
            path=todo.popleft()
            if path in seen:continue
            seen.add(path);d=self.info(path)
            counts["unsupportedSearchEntries"]+=d["unsupported"]
            counts["versionNeedsOutsideNeeded"]+=len(set(d["needs"])-d["needed"])
            for name in sorted(d["needed"]):
                if sum(edges.values())>=MAX_EDGES:raise BoundaryError("edge budget")
                dep,via_link,status,_=self.lookup(name,d["paths"])
                if dep is not None:
                    obj=self.info(dep)
                    required=d["needs"].get(name,set())
                    if required:
                        version_edges+=1
                        if not required<=obj["defs"]:status="VERSION_UNSATISFIED"
                    if obj["soname"] not in (None,name):counts["sonameDifferences"]+=1
                    if via_link:counts["resolvedViaSymlink"]+=1
                    # A dense dependency graph may have hundreds of edges to
                    # the same providers. Admit each object only once.
                    if dep not in scheduled:
                        if len(scheduled)>=MAX_OBJECTS:raise BoundaryError("object budget")
                        scheduled.add(dep);todo.append(dep)
                edges[status]+=1
                if path==start:direct[status]+=1
        if todo:raise BoundaryError("closure budget")
        interp=interpreter(metadata(start,"-l"));interp_state="NO_PT_INTERP"
        if interp is not None:
            try:
                path,links=contained_regular(self.root,interp)
                h=elf_identity(path)
                interp_state="MATCH_STATIC" if machine_matches(h,self.expected) and h["type"] in (2,3) else "WRONG_ELF"
            except (OSError,BoundaryError):interp_state="UNRESOLVED"
        # This is deliberately not a loader success or versioned-symbol relocation claim.
        return dict(objects=len(seen),edges=sum(edges.values()),edgeStates=dict(edges),
            directEdgeStates=dict(direct),versionRequirementEdges=version_edges,
            resolvedViaSymlink=counts["resolvedViaSymlink"],sonameDifferences=counts["sonameDifferences"],
            unsupportedSearchEntries=counts["unsupportedSearchEntries"],
            versionNeedsOutsideNeeded=counts["versionNeedsOutsideNeeded"],
            interpreter=interp_state,
            allEdgesFoundInModel=bool(edges) and set(edges)=={"FOUND"} and not counts["unsupportedSearchEntries"]
                and not counts["versionNeedsOutsideNeeded"] and interp_state in ("NO_PT_INTERP","MATCH_STATIC"))

def unit_facts(root,path,meshd):
    text=path.read_text(encoding="utf-8",errors="strict")
    directives=collections.defaultdict(list);section=None
    for line in text.splitlines():
        s=line.strip()
        if not s or s.startswith(("#",";")):continue
        if s.endswith("\\"):return {"status":"UNSUPPORTED_CONTINUATION"}
        if s.startswith("[") and s.endswith("]"):section=s[1:-1];continue
        if "=" in s:
            k,v=s.split("=",1)
            directives[(section,k.strip())].append(v.strip())
    entries=directives[("Service","ExecStart")]
    typ=directives[("Service","Type")]
    out=dict(status="STATIC_UNIT",execStartCount=len(entries),
        type=typ[0] if len(typ)==1 and typ[0] in ("simple","forking","notify","oneshot","dbus","idle","exec") else "UNCLASSIFIED",
        hasEnvironmentFile=bool(directives[("Service","EnvironmentFile")]),
        hasWorkingDirectory=bool(directives[("Service","WorkingDirectory")]),
        orderingDirectiveCount=sum(len(directives[("Unit",k)]) for k in ("After","Before")),
        dependencyDirectiveCount=sum(len(directives[("Unit",k)]) for k in ("Wants","Requires","BindsTo","Requisite")),
        entrypoint="UNRESOLVED",argumentCount=None)
    if len(entries)!=1:return out
    try:
        parts=shlex.split(entries[0],posix=True)
        if not parts or not parts[0].startswith("/") or any(x in parts[0] for x in ("$","%")):return out
        exe,_=contained_regular(root,parts[0])
        with exe.open("rb") as f:header=f.read(20)
        out["entrypoint"]="EXACT_PINNED_MESHD" if exe==meshd else "OTHER_ELF" if elf(header) else "SCRIPT" if header.startswith(b"#!") else "OTHER_REGULAR"
        out["argumentCount"]=len(parts)-1
    except (OSError,ValueError):pass
    return out

def safe_reason(e):
    # Explicit, closed reason vocabulary; do not emit readelf output or paths.
    reasons={
        "invalid guest path":"INVALID_GUEST_PATH",
        "path budget":"PATH_BUDGET",
        "root traversal":"ROOT_TRAVERSAL",
        "symlink budget":"SYMLINK_BUDGET",
        "non-directory parent":"NON_DIRECTORY_PARENT",
        "not a regular file":"NOT_REGULAR",
        "object byte budget":"OBJECT_BYTES",
        "search path shape":"SEARCH_PATH_SHAPE",
        "version provider shape":"VERSION_PROVIDER_SHAPE",
        "version need shape":"VERSION_NEED_SHAPE",
        "version definition shape":"VERSION_DEFINITION_SHAPE",
        "interpreter shape":"INTERPRETER_SHAPE",
        "entry budget":"ENTRY_BUDGET",
        "object budget":"OBJECT_BUDGET",
        "ELF identity mismatch":"ELF_IDENTITY_MISMATCH",
        "unparsed version needs":"UNPARSED_VERNEED",
        "unparsed version definitions":"UNPARSED_VERDEF",
        "edge budget":"EDGE_BUDGET",
        "closure budget":"CLOSURE_BUDGET",
        "dynamic name shape":"DYNAMIC_NAME_SHAPE",
        "dynamic cardinality":"DYNAMIC_CARDINALITY",
        "readelf rejected or exceeded bound":"READELF_REFUSED",
    }
    return reasons.get(str(e),"UNCLASSIFIED_BOUNDARY") if isinstance(e,ValueError) else "IO_OR_TOOL_FAILURE"

def target_run(target,donor,report):
    version,url,size,pin,source=TARGETS[target]
    sys.path.insert(0,str(donor/"scripts"))
    from fritz_qemu_user_probe import acquire_exact
    idx=0 if target=="7590" else 1
    with tempfile.TemporaryDirectory(prefix="guest-loader-audit-") as d:
        tmp=P(d);image=tmp/"image"
        report["imageIdentity"]=acquire_exact(image,url=url,expected_size=size,expected_sha256=pin)
        roots=extract(image,tmp);choices=[]
        for root in roots:
            names,entries=index_root(root)
            if all(len(names[k])==1 for k in [*PINS,*UNIT_PINS]):choices.append((root,names,entries))
        if len(choices)!=1:raise BoundaryError("cohort root cardinality")
        root,names,entries=choices[0];cohort={}
        for name,pins in PINS.items():
            path=names[name][0]
            if digest(path)!=pins[idx]:raise BoundaryError("component identity")
            cohort[name]=path
        for name,pin_unit in UNIT_PINS.items():
            p=names[name][0]
            if p.stat().st_size>65536 or digest(p)!=pin_unit:raise BoundaryError("unit identity")
        expected=elf_identity(cohort["meshd"])
        if not expected or expected["machine"]!=(8 if idx==0 else 40):raise BoundaryError("target architecture")
        report.update(version=version,sourceClass=source,componentPinsMatched=len(cohort),unitPinsMatched=len(UNIT_PINS),
                      rootEntries=entries,components={},units={})
        for name,path in cohort.items():
            try:report["components"][name]=Audit(root,expected).closure(path)
            except (OSError,ValueError,subprocess.SubprocessError) as e:
                report["components"][name]={"status":"UNCLASSIFIED","errorClass":type(e).__name__,
                    "reason":safe_reason(e)}
        for name in UNIT_PINS:report["units"][name]=unit_facts(root,names[name][0],cohort["meshd"])
        report["primitiveReferences"]={}
        for name in ("libavmuspmesh.so.1.0.0","libmeshd.so.0","libmesh_shared.so.0"):
            try:report["primitiveReferences"][name]=primitive_facts(cohort[name])
            except (OSError,ValueError,subprocess.SubprocessError) as e:
                report["primitiveReferences"][name]={"status":"UNCLASSIFIED","errorClass":type(e).__name__}
        report["primitiveStatus"]="PASS_STATIC_REFERENCES" if all(v.get("claim")=="LEXICAL_REFERENCES_ONLY" for v in report["primitiveReferences"].values()) else "PARTIAL_STATIC_REFERENCES"
        try:
            report["boundaryReferences"]=boundary_facts(cohort)
            report["boundaryStatus"]="PASS_STATIC_CANDIDATES"
        except (OSError,ValueError,subprocess.SubprocessError) as e:
            report["boundaryStatus"]="UNCLASSIFIED"
            report["boundaryErrorClass"]=type(e).__name__
        if digest(image)!=pin:raise BoundaryError("image drift")
        report["status"]="PASS_STATIC_AUDIT" if all("edgeStates" in v for v in report["components"].values()) else "PARTIAL_STATIC_AUDIT"

def main(target,out,donor):
    report=dict(schema="public.guest-dependency-audit/v1",target=target,status="NOT_QUALIFIED",
        vendorExecuted=False,nativeMesh=False,actualLoaderResolution=False,
        versionedRelocationsVerified=False,signatureVerified=False,privateCustody=False,
        searchModel="per-object RUNPATH else RPATH, ORIGIN expansion, /lib and /usr/lib only")
    try:
        if os.geteuid()==0:raise BoundaryError("unprivileged required")
        target_run(target,donor,report)
    except Exception as e:report["errorClass"]=type(e).__name__
    out.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    for name,row in report.get("components",{}).items():print("LOADER_COMPONENT",target,name,json.dumps(row,sort_keys=True),flush=True)
    for name,row in report.get("units",{}).items():print("LOADER_UNIT",target,name,json.dumps(row,sort_keys=True),flush=True)
    for name,row in report.get("primitiveReferences",{}).items():print("PRIMITIVE_COMPONENT",target,name,json.dumps(row,sort_keys=True),flush=True)
    print("PRIMITIVE_VERDICT",target,report.get("primitiveStatus","NOT_QUALIFIED"),flush=True)
    for consumer,rows in report.get("boundaryReferences",{}).get("pairs",{}).items():
        for provider,row in rows.items():print("BOUNDARY_PAIR",target,consumer,provider,json.dumps(row,sort_keys=True),flush=True)
    print("BOUNDARY_VERDICT",target,report.get("boundaryStatus","NOT_QUALIFIED"),flush=True)
    print("LOADER_VERDICT",target,report["status"],"componentPins",report.get("componentPinsMatched",0),
          "unitPins",report.get("unitPinsMatched",0),"error",report.get("errorClass","NONE"),flush=True)
    return 0 if report["status"]=="PASS_STATIC_AUDIT" and report.get("primitiveStatus")=="PASS_STATIC_REFERENCES" and report.get("boundaryStatus")=="PASS_STATIC_CANDIDATES" else 2

class Controls(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory();self.addCleanup(d.cleanup);self.root=P(d.name)
        (self.root/"lib").mkdir();(self.root/"usr").mkdir();(self.root/"usr/lib").mkdir()
    def test_guest_absolute(self):
        p=self.root/"usr/lib/libx.so";p.write_bytes(b"fixture")
        (self.root/"lib/libx.so").symlink_to("/usr/lib/libx.so")
        self.assertEqual(contained_regular(self.root,"/lib/libx.so"),(p,1))
    def test_guest_relative(self):
        p=self.root/"usr/lib/libx.so";p.write_bytes(b"fixture")
        (self.root/"lib/libx.so").symlink_to("../usr/lib/libx.so")
        self.assertEqual(contained_regular(self.root,"/lib/libx.so"),(p,1))
    def test_absolute_directory(self):
        p=self.root/"usr/lib/libx.so";p.write_bytes(b"fixture")
        (self.root/"alias").symlink_to("/usr/lib")
        self.assertEqual(contained_regular(self.root,"/alias/libx.so"),(p,1))
    def test_missing_host_path(self):
        (self.root/"lib/x").symlink_to("/etc/passwd")
        with self.assertRaises(FileNotFoundError):contained_regular(self.root,"/lib/x")
    def test_escape(self):
        (self.root/"lib/x").symlink_to("../../outside")
        with self.assertRaises(BoundaryError):contained_regular(self.root,"/lib/x")
    def test_loop(self):
        (self.root/"lib/x").symlink_to("y");(self.root/"lib/y").symlink_to("x")
        with self.assertRaises(BoundaryError):contained_regular(self.root,"/lib/x")
    def test_non_regular(self):
        with self.assertRaises(BoundaryError):contained_regular(self.root,"/lib")
    def test_search_model(self):
        self.assertEqual(search_paths("(RUNPATH) Library runpath: [$ORIGIN/../lib:$LIB::relative]\n(RPATH) Library rpath: [/unused]","/usr/bin/a"),(["/usr/bin/../lib","/lib","/usr/lib"],3))
    def test_version_info(self):
        raw="Version needs section '.gnu.version_r':\n  0: Version: 1 File: libx.so Cnt: 1\n  0x10: Name: V1 Flags: none Version: 2\nVersion definition section '.gnu.version_d':\n  0: Rev: 1 Flags: none Index: 2 Cnt: 1 Name: V2\n"
        self.assertEqual(version_info(raw),({"libx.so":{"V1"}},{"V2"}))
    def test_lookup_wrong_elf(self):
        p=self.root/"lib/libx.so";p.write_bytes(b"not ELF")
        a=Audit(self.root,dict(machine=8,**{"class":32},endian="big"))
        self.assertEqual(a.lookup("libx.so",["/lib"])[2],"WRONG_ELF")
    def test_lookup_ambiguity(self):
        for d in ("lib","usr/lib"):(self.root/d/"libx.so").write_bytes(b"x")
        a=Audit(self.root,{})
        self.assertEqual(a.lookup("libx.so",["/lib","/usr/lib"])[2],"AMBIGUOUS_MODEL")
    def test_actual_versioned_native_fixture(self):
        r=self.root;lib=r/"lib/libx.so.1";src=r/"x.c";ver=r/"x.map"
        src.write_text("int public_fixture(void){return 1;}\n")
        ver.write_text("FIXTURE_1 { global: public_fixture; local: *; };\n")
        subprocess.run(["cc","-shared","-fPIC","-nostdlib","-Wl,-soname,libx.so.1","-Wl,--version-script="+str(ver),str(src),"-o",str(lib)],check=True,capture_output=True,timeout=20)
        (r/"lib/libx.so").symlink_to("libx.so.1")
        s=r/"y.c";y=r/"usr/lib/liby.so";s.write_text("extern int public_fixture(void); int use_fixture(void){return public_fixture();}\n")
        subprocess.run(["cc","-shared","-fPIC","-nostdlib",str(s),"-L"+str(r/"lib"),"-lx","-o",str(y)],check=True,capture_output=True,timeout=20)
        needs,defs=version_info(metadata(y,"-V"))
        self.assertEqual(needs,{"libx.so.1":{"FIXTURE_1"}})
        self.assertIn("FIXTURE_1",version_info(metadata(lib,"-V"))[1])
        closure=Audit(r,elf_identity(y)).closure(y)
        self.assertEqual(closure["edgeStates"],{"FOUND":1})
        self.assertEqual(closure["versionRequirementEdges"],1)
        self.assertTrue(closure["allEdgesFoundInModel"])
    def test_unit_no_raw_arguments(self):
        p=self.root/"lib/service";p.write_bytes(b"#!/bin/sh\n")
        unit=self.root/"test.service"
        unit.write_text("[Unit]\nAfter=private-other.service\n[Service]\nType=notify\nExecStart=/lib/service SECRET_FIXTURE\n")
        facts=unit_facts(self.root,unit,p)
        self.assertEqual(facts["entrypoint"],"EXACT_PINNED_MESHD")
        self.assertEqual(facts["argumentCount"],1)
        self.assertNotIn("SECRET_FIXTURE",json.dumps(facts))
    def test_dense_graph_unique_admission(self):
        from unittest import mock
        # 25 distinct providers and 600 edges; the old per-queue-pop
        # budget rejected this even though the object count was small.
        names=[P("provider-"+str(i)) for i in range(25)]
        class Fixture(Audit):
            def info(self,path):
                return dict(needed={str(p) for p in names if p!=path},soname=None,needs={},
                            defs=set(),paths=["/lib"],unsupported=0)
            def lookup(self,name,paths):return P(name),False,"FOUND",1
        with mock.patch(__name__+".metadata",return_value=""):
            c=Fixture(self.root,{}).closure(names[0])
        self.assertEqual(c["objects"],25)
        self.assertEqual(c["edges"],600)
        self.assertTrue(c["allEdgesFoundInModel"])
    def test_closed_failure_reason(self):
        self.assertEqual(safe_reason(BoundaryError("closure budget")),"CLOSURE_BUDGET")
        self.assertEqual(safe_reason(ValueError("/private/fixture SECRET")),"UNCLASSIFIED_BOUNDARY")
if __name__=="__main__":
    if sys.argv[1]=="selftest":unittest.main(argv=[sys.argv[0]],verbosity=2)
    else:raise SystemExit(main(sys.argv[1],P(sys.argv[2]),P(sys.argv[3])))
