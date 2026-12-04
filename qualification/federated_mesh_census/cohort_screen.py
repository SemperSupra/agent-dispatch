#!/usr/bin/env python3
"""D0j: original stock consumer startup with/without original provider.

Only normal entrypoints in the existing isolated workcell. No new protocol
messages, endpoint substitutes, credentials, or configuration. The treatment
is witnessed provider process/socket availability, NOT service readiness.
"""
import collections,random,unittest
from kernel_witness import repeat_facts
from ipc_witness import host_connects,guest_connects

def schedule(target):
    a=[False,True];random.Random(93+int(target)).shuffle(a)
    return [{"block":b,"runtime":"PRESENT_RW","tmpPresent":True,"providerPresent":v}
            for b,order in ((1,a),(2,list(reversed(a)))) for v in order]

def availability(samples):
    if len(samples)!=2:return False
    r=repeat_facts(samples)
    return (r["stableProviderIncarnations"]==1 and r["stableSocketOwnershipPairs"]==3
            and all(s["exactProviderProcesses"]==1 and s["datagramSockets"]==3
                    and s["stableOwnedNamedUnixSockets"]==3
                    and s["unreadableProcEntries"]==s["foreignQemuArgv"]==s["transientProcRaces"]==0
                    for s in r["samples"]))

def consumer_facts(g,h,m,qemu):
    gs=guest_connects(g);pid,hs,scope=host_connects(h,qemu)
    endpoints={x[4] for x in hs if x[4] is not None}
    ok=bool(gs and hs and scope["targetExecObserved"] and not scope["foreignSocketOrConnectLines"]
            and not scope["unfinishedOrResumedLines"] and not m["traceAtByteLimit"]
            and len({x[0] for x in gs})==1
            and [(fd,state) for _,fd,state in gs]==[(fd,state) for fd,state,_,_,_ in hs]
            and all(x[2]=="UNIX" and x[3]=="UNIX" and x[4] is not None for x in hs))
    m.update(guestConnects=len(gs),hostConnects=len(hs),orderedWitnessMatched=ok,
             distinctDecodedEndpoints=len(endpoints),hostConnectResults=dict(collections.Counter(x[1] for x in hs)))
    return m,endpoints if ok else set()

def evaluate(rows):
    if len(rows)!=4 or {x["block"] for x in rows}!={1,2}:raise ValueError("design cardinality")
    cells=[]
    for block in (1,2):
        group=[x for x in rows if x["block"]==block]
        if len(group)!=2 or {x["providerPresent"] for x in group}!={True,False}:raise ValueError("design balance")
        for r in group:
            o=r["observation"]
            c=o.get("repeatConsumer",{})
            b=o.get("consumer",{})
            if (r.get("namespaceExitCode")!=0 or o["status"]!="OBSERVED_COHORT"
                    or o.get("availabilityAdmitted") is not True or o.get("sameDecodedEndpointSetAsBaseline") is not True
                    or any(x.get("launcherReaped") is not True or x.get("traceAtByteLimit") is not False
                           or x.get("orderedWitnessMatched") is not True for x in (b,c))):
                raise ValueError("incomplete consumer or treatment witness")
            cells.append({"block":block,"providerPresent":r["providerPresent"],
                          "consumerExitCode":c["exitCode"],"consumerRunningAtObservation":c["runningAtObservation"],
                          "consumerConnectResults":c["hostConnectResults"],"orderedWitnessMatched":c["orderedWitnessMatched"],
                          "availabilityAdmitted":o["availabilityAdmitted"],"sameDecodedEndpointSetAsBaseline":o["sameDecodedEndpointSetAsBaseline"]})
    return {"cells":cells,"claim":"ORIGINAL_CONSUMER_STARTUP_CONDITIONAL_ON_PROVIDER_SOCKET_AVAILABILITY",
            "transactionVerified":False,"serviceReadyVerified":False}

class Controls(unittest.TestCase):
    def test_schedule(self):
        for t in ("7590","3000"):
            r=schedule(t);self.assertEqual(r,schedule(t))
            self.assertEqual([x["providerPresent"] for x in r[:2]],list(reversed([x["providerPresent"] for x in r[2:]])))
    def test_availability(self):
        key=(12,123);o={key:{1,2,3}};s={1:{},2:{},3:{}}
        f={"exactProviderProcesses":1,"datagramSockets":3,"stableOwnedNamedUnixSockets":3,
           "unreadableProcEntries":0,"foreignQemuArgv":0,"transientProcRaces":0}
        self.assertTrue(availability([(o,s,f),(o,s,f)]))
        self.assertFalse(availability([(o,s,f),({(12,124):{1,2,3}},s,f)]))
        self.assertFalse(availability([(o,s,f),(o,s,dict(f,unreadableProcEntries=1))]))
    def test_consumer_unknown(self):
        m={"traceAtByteLimit":False}
        r,e=consumer_facts("","",m,"/.cre-qemu-static")
        self.assertFalse(r["orderedWitnessMatched"]);self.assertEqual(e,set())
    def test_evaluate_requires_treatment(self):
        with self.assertRaises(ValueError):evaluate([])
        rows=[]
        for c in schedule("7590"):
            rows.append({**c,"namespaceExitCode":0,"observation":{"status":"OBSERVED_COHORT","availabilityAdmitted":True,
                "consumer":{"launcherReaped":True,"traceAtByteLimit":False,"orderedWitnessMatched":True},
                "sameDecodedEndpointSetAsBaseline":True,"repeatConsumer":{"exitCode":1,"runningAtObservation":False,
                "launcherReaped":True,"traceAtByteLimit":False,"hostConnectResults":{"ENOENT":16},"orderedWitnessMatched":True}}})
        self.assertEqual(len(evaluate(rows)["cells"]),4);self.assertFalse(evaluate(rows)["transactionVerified"])
        import copy
        for field in ("status","availabilityAdmitted","sameDecodedEndpointSetAsBaseline"):
            changed=copy.deepcopy(rows);changed[0]["observation"][field]=False
            with self.assertRaises(ValueError):evaluate(changed)
        for phase in ("consumer","repeatConsumer"):
            for field in ("launcherReaped","traceAtByteLimit","orderedWitnessMatched"):
                changed=copy.deepcopy(rows);changed[0]["observation"][phase][field]=not changed[0]["observation"][phase][field]
                with self.assertRaises(ValueError):evaluate(changed)
        changed=copy.deepcopy(rows);changed[0]["namespaceExitCode"]=1
        with self.assertRaises(ValueError):evaluate(changed)

if __name__=="__main__":unittest.main()
