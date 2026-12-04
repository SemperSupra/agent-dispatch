#!/usr/bin/env python3
"""D0d: isolated generic Ethernet inventory screen, plus stock ordering audit.

No provider substitution, credentials, membership, physical link or external
traffic. A dummy interface has no peer. Only aggregate observations leave scratch.
A single service ordering relation is not proof of a requirement.
"""
import collections,json,os,pathlib,random,re,shlex,stat,subprocess,unittest
from census import MAX_ENTRIES,MAX_FILE,digest
from loader import contained_regular,elf_identity,machine_matches,Audit

P=pathlib.Path
NAME=re.compile(r"^[A-Za-z0-9_.@-]{1,160}\.service$")
IFACE="cretest0"
ADDR="192.0.2.1"
MAC="02:00:00:00:00:01"

def run_ip(args):
    p=subprocess.run(["ip",*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=10)
    return p.stdout

def no_default_routes():
    for fam in ("-4","-6"):
        if json.loads(run_ip([fam,"-j","route","show","default"])):raise ValueError("external default route")

def verify_inventory(present):
    links=json.loads(run_ip(["-j","-d","link","show"]))
    expected={"lo",IFACE} if present else {"lo"}
    if {r["ifname"] for r in links}!=expected:raise ValueError("unexpected network inventory")
    for r in links:
        if r.get("master") is not None or r.get("link_netnsid") is not None:raise ValueError("linked network")
        if "UP" not in r.get("flags",[]):raise ValueError("interface not up")
    if present:
        d=next(x for x in links if x["ifname"]==IFACE)
        if d.get("linkinfo",{}).get("info_kind")!="dummy" or d.get("address")!=MAC:raise ValueError("dummy identity")
        addresses=json.loads(run_ip(["-4","-j","addr","show","dev",IFACE]))
        rows=[(a.get("local"),a.get("prefixlen")) for r in addresses for a in r.get("addr_info",[]) if a.get("family")=="inet"]
        if rows!=[(ADDR,32)]:raise ValueError("dummy address")
    no_default_routes()
    return {"loopbackUp":True,"dummyPresent":present,"interfaceCount":len(links),
            "dummyHasNoPeer":present,"externalDefaultRoute":False}

def install_inventory(present):
    # Must be called only after existing verify_scope confirms fresh loopback-only
    # network namespace. The dummy interface has no peer and no external route.
    verify_inventory(False)
    if present:
        run_ip(["link","add","name",IFACE,"address",MAC,"type","dummy"])
        run_ip(["-4","addr","add",ADDR+"/32","dev",IFACE])
        run_ip(["link","set",IFACE,"up"])
    return verify_inventory(present)

def read_unit(p):
    if p.stat().st_size>65536:raise ValueError("unit byte budget")
    directives=collections.defaultdict(list);section=None
    for line in p.read_text(encoding="utf-8",errors="strict").splitlines():
        s=line.strip()
        if not s or s.startswith(("#",";")):continue
        if s.endswith("\\"):raise ValueError("unit continuation")
        if s.startswith("[") and s.endswith("]"):section=s[1:-1]
        elif "=" in s:
            k,v=s.split("=",1);directives[(section,k.strip())].append(v.strip())
    return directives

def predecessor_audit(root,provider,provider_unit_pin):
    units=collections.defaultdict(list);count=0
    for folder,dirs,files in os.walk(root,followlinks=False):
        dirs[:]=sorted(n for n in dirs if not (P(folder)/n).is_symlink())
        for name in sorted(files):
            count+=1
            if count>MAX_ENTRIES:raise ValueError("entry budget")
            p=P(folder)/name
            if NAME.fullmatch(name) and not p.is_symlink() and p.is_file():units[name].append(p)
    candidates=units["avmipcd.service"]
    if len(candidates)!=1 or digest(candidates[0])!=provider_unit_pin:raise ValueError("provider unit pin")
    d=read_unit(candidates[0])
    after=sorted({x for v in d[("Unit","After")] for x in v.split() if NAME.fullmatch(x)})
    out={"afterServiceReferences":len(after),"predecessors":[],"predecessorExecuted":False,"requiredDependencyProven":False}
    for name in after[:16]:
        paths=units.get(name,[])
        row={"regularUnitCandidates":len(paths),"entrypointKind":"UNRESOLVED"}
        out["predecessors"].append(row)
        if len(paths)!=1:continue
        u=paths[0];ds=read_unit(u);row["unitSha256"]=digest(u)
        typ=ds[("Service","Type")]
        row["unitType"]=typ[0] if len(typ)==1 and typ[0] in ("notify","oneshot","simple","forking","exec","idle","dbus") else "DEFAULT_OR_UNKNOWN"
        row["orderingReferences"]=sum(len(v.split()) for k in ("After","Before") for v in ds[("Unit",k)])
        row["requiredReferences"]=sum(len(v.split()) for k in ("Requires","Wants","BindsTo","Requisite") for v in ds[("Unit",k)])
        row["prePostCount"]=sum(len(ds[("Service",k)]) for k in ("ExecStartPre","ExecStartPost"))
        row["environmentCount"]=sum(len(ds[("Service",k)]) for k in ("Environment","EnvironmentFile"))
        row["execStartCount"]=len(ds[("Service","ExecStart")])
        if row["execStartCount"]!=1:continue
        try:
            args=shlex.split(ds[("Service","ExecStart")][0])
            if not args or not args[0].startswith("/") or any(x in args[0] for x in ("$","%")):continue
            exe,_=contained_regular(root,args[0])
            if exe.stat().st_size>MAX_FILE:continue
            row["entrypointSha256"]=digest(exe);row["argumentCount"]=len(args)-1
            row["entrypointKind"]="ELF" if elf_identity(exe) else "SCRIPT" if exe.open("rb").read(2)==b"#!" else "OTHER_REGULAR"
            if row["entrypointKind"]=="ELF":
                row["sameAbi"]=machine_matches(elf_identity(exe),elf_identity(provider))
                if row["sameAbi"]:row["staticClosure"]=Audit(root,elf_identity(provider)).closure(exe)
        except (OSError,ValueError):row["entrypointAuditIncomplete"]=True
    return out

def schedule(target):
    seed=87+int(target);rng=random.Random(seed);levels=[False,True];rng.shuffle(levels)
    return [{"block":b,"dummy":v} for b,order in ((1,levels),(2,list(reversed(levels)))) for v in order]

def evaluate(rows):
    if len(rows)!=4 or {r["block"] for r in rows}!={1,2}:raise ValueError("design cardinality")
    pairs=[]
    for block in (1,2):
        cells=[r for r in rows if r["block"]==block]
        if len(cells)!=2 or {r["dummy"] for r in cells}!={False,True}:raise ValueError("design imbalance")
        if any(r["observation"]["status"]!="OBSERVED_PROVIDER_STARTUP" for r in cells):raise ValueError("incomplete treatment")
        a,b=(next(r["observation"]["provider"] for r in cells if r["dummy"]==v) for v in (False,True))
        pairs.append({"block":block,"sameExitCode":a["exitCode"]==b["exitCode"],
                      "sameLiveness":a["runningAtObservation"]==b["runningAtObservation"],
                      "baselineBindAttempts":a["hostBindWitness"]["bindAttempts"],
                      "dummyBindAttempts":b["hostBindWitness"]["bindAttempts"],
                      "baselineGuestSyscalls":a["guestTrace"]["guestSyscallLines"],
                      "dummyGuestSyscalls":b["guestTrace"]["guestSyscallLines"]})
    return {"pairs":pairs,"claim":"GENERIC_INVENTORY_SCREEN_ONLY","providerReadyVerified":False}

class Controls(unittest.TestCase):
    def test_schedule(self):
        for target in ("7590","3000"):
            a=schedule(target);self.assertEqual(a,schedule(target))
            self.assertEqual([x["dummy"] for x in a[:2]],list(reversed([x["dummy"] for x in a[2:]])))
    def test_evaluate_requires_all_cells(self):
        with self.assertRaises(ValueError):evaluate([])
        rows=[]
        for c in schedule("7590"):
            rows.append({**c,"observation":{"status":"OBSERVED_PROVIDER_STARTUP","provider":{"exitCode":0,"runningAtObservation":False,"hostBindWitness":{"bindAttempts":int(c["dummy"])},"guestTrace":{"guestSyscallLines":12}}}})
        r=evaluate(rows);self.assertEqual(len(r["pairs"]),2);self.assertFalse(r["providerReadyVerified"])
        self.assertEqual(r["pairs"][0]["dummyBindAttempts"],1)
        rows[0]["observation"]["status"]="NOT_QUALIFIED"
        with self.assertRaises(ValueError):evaluate(rows)
    def test_unit_parser(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            f=P(d)/"unit";f.write_text("[Unit]\nAfter=one.service two.service\n[Service]\nType=oneshot\nExecStart=/bin/true\n")
            r=read_unit(f);self.assertEqual(r[("Unit","After")],["one.service two.service"])
            self.assertEqual(r[("Service","ExecStart")],["/bin/true"])

if __name__=="__main__":unittest.main()
