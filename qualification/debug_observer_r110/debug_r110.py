#!/usr/bin/env python3
"""Observer-only correction for a pinned, isolated stock QEMU/GDB harness."""
import hashlib,json,pathlib,sys

P=pathlib.Path
PINS={"debug_startup.py":"471b6fe0191abcc6ba1ab09656aa4ff94da39de4",
      "guest_debug_script.py":"17107b151dbda83801639163783607e79edb993a"}

def blob(b):
    return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()

def qualify(r):
    d=r.get("debugger",{});t=r.get("shmTreatment",{});c=r.get("capture",{})
    safe=(t.get("present") is True and t.get("sameUidProbe")=="MAPPED_WRITE_READBACK"
          and t.get("initiallyEmpty") is True and t.get("noFabricatedState") is True
          and r.get("sameUidLoggingProbe")=="SUCCESS" and r.get("loggingSocketRetired") is True
          and r.get("retirement",{}).get("allNamespaceChildrenRetired") is True
          and r.get("traceAtByteLimit") is False and c.get("receiveBudgetReached") is False
          and c.get("truncatedDatagrams")==0 and c.get("replySent") is False and c.get("payloadPersisted") is False)
    entry=bool(d.get("stockCodeWitness") is True and d.get("mainEntryObserved") is True
               and (d.get("actualMainIdentityVerified") is True or d.get("candidateMainPointerVerified") is True))
    path=bool(entry and d.get("firstInstructionByteMatch") is True
              and type(d.get("stepsObserved")) is int and d["stepsObserved"]>0)
    exit_agreement=bool(d.get("processExitObserved") is True and r.get("targetExitedBeforeRetirement") is True
                        and type(d.get("observedExitCode")) is int and d["observedExitCode"]==r.get("targetExitCode"))
    return {"boundaryComplete":safe,"entryObserved":entry,"instructionPathObserved":path,
            "naturalLauncherExitAgreement":exit_agreement,"serviceReadyVerified":False,
            "nativeMeshVerified":False,"observerNeutralityVerified":False}

def replace(s,old,new):
    if s.count(old)!=1:raise ValueError("pinned source context mismatch: "+old[:60])
    return s.replace(old,new)

def augment(directory):
    directory=P(directory)
    source={n:(directory/n).read_bytes() for n in PINS}
    if any(blob(b)!=PINS[n] for n,b in source.items()):raise ValueError("source pin mismatch")
    s=source["debug_startup.py"].decode()
    s=replace(s,"from logging_doe import Sink,verify_mount,probe",
              "from logging_doe import Sink,verify_mount,probe\nfrom shm_doe import install as install_shm\nfrom debug_r110 import qualify")
    s=replace(s,'        path=verify_mount(root);sink=Sink(path)',
              '        r["shmTreatment"]=install_shm(root,True,uid,gid,cap)\n        path=verify_mount(root);sink=Sink(path)')
    s=replace(s,'        if probe(root,uid,gid,cap,sink)!="SUCCESS":raise ValueError("logging probe")',
              '        r["sameUidLoggingProbe"]=probe(root,uid,gid,cap,sink)\n        if r["sameUidLoggingProbe"]!="SUCCESS":raise ValueError("logging probe")')
    s=replace(s,'                    preexec_fn=lambda:drop_and_chroot(root,uid,gid,cap))',
              '                    preexec_fn=lambda:(bounded(),drop_and_chroot(root,uid,gid,cap)))')
    s=replace(s,'                r["capture"]=sink.report()\n                r["retirement"]=retire(q);q=None',
              '                r["capture"]=sink.report()\n                r["namespaceChildrenBeforeRetirement"]=len(namespace_children())\n                r["retirement"]=retire(q);q=None')
    s=replace(s,'        d=r.get("debugger",{})\n        if d.get("runtimePathVerified") and d.get("stockCodeWitness") and r["targetExitedBeforeRetirement"] and d.get("observedExitCode")==r["targetExitCode"] and r["retirement"]["allNamespaceChildrenRetired"] and not r["traceAtByteLimit"]:\n            r["status"]="OBSERVED_DEBUGGER_PATH"\n        else:r["status"]="PARTIAL_DEBUGGER_PATH"',
              '        r["status"]="PARTIAL_DEBUGGER_PATH"')
    s=replace(s,'        out.write_text(json.dumps(r,sort_keys=True)+"\\n")\n    return 0',
              '        r["qualification"]=qualify(r)\n        if r["qualification"]["boundaryComplete"]:\n            r["status"]="OBSERVED_DEBUGGER_PATH" if r["qualification"]["instructionPathObserved"] else "PARTIAL_DEBUGGER_PATH"\n        out.write_text(json.dumps(r,sort_keys=True)+"\\n")\n    return 0')
    s=replace(s,'    return 0 if r["status"]=="OBSERVED_DEBUGGER_PATH" else 2',
              '    return 0 if r.get("namespaceExitCode")==0 and r.get("stockImageUnchanged") is True and r.get("selectedComponentsUnchanged") is True and r.get("observation",{}).get("qualification",{}).get("boundaryComplete") is True else 2')
    g=source["guest_debug_script.py"].decode()
    g=replace(g,'    return op in ("jal","jalr","bal","jalx") if mips else op in ("bl","blx")',
              '    if mips:return op in ("jal","jalr","bal","jalx")\n    return op in ("bl","blx") or any(op==base+cond for base in ("bl","blx") for cond in ("eq","ne","cs","hs","cc","lo","mi","pl","vs","vc","hi","ls","ge","lt","gt","le"))')
    g=replace(g,'        r["entryInstructionObserved"]=True\n        r["stage"]="ARM_ENTRY_CALL"',
              '        r["entryInstructionObserved"]=True\n        r["entryThumbModeObserved"]=bool(reg("cpsr")&32)\n        r["entryModeMatchesElfBit"]=r["entryThumbModeObserved"]==bool(plan["entry"]&1)\n        r["stage"]="ARM_ENTRY_CALL"\n        save()')
    g=replace(g,'        nentry=0\n        while nentry<64 and not exited:',
              '''        nentry=0
        # A unique static entry-call candidate is only an observation waypoint.
        # Verify live bytes, instruction state and actual decoded call before
        # reading the ABI argument. Never force a call, return or register value.
        ec=plan.get("entryCall")
        if type(ec) is int and entry_base<=ec<entry_base+128 and r["entryModeMatchesElfBit"]:
            r["staticEntryCallCandidate"]=True
            if not check_bytes(ec,bias) or not stop_at(thumb_addr(ec+bias)):
                raise ValueError("entry call waypoint not witnessed")
            r["staticEntryCallWaypointObserved"]=True
        else:r["staticEntryCallCandidate"]=False
        while nentry<64 and not exited:''')
    g=replace(g,'            asm,_=read_insn();op,args=opof(asm)\n            nentry+=1\n            if iscall(op):break',
              '            asm,n=read_insn();op,args=opof(asm)\n            nentry+=1\n            r["entryStepsObserved"]=nentry\n            r["entryInstructionLength"]=n\n            save()\n            if iscall(op) and check_bytes(loc,bias):break')
    g=replace(g,'        if not stop_at(value):raise ValueError("candidate not entered")',
              '        save()\n        if not stop_at(value):raise ValueError("candidate not entered")\n        r["candidateEntryModeMatchesPointer"]=bool(reg("cpsr")&32)==bool(value&1)\n        if not r["candidateEntryModeMatchesPointer"]:raise ValueError("candidate instruction state mismatch")')
    g=replace(g,'    r["mainEntryObserved"]=True;r["stage"]="OBSERVE_PATH";save()',
              '    r["mainEntryObserved"]=True;r["stage"]="OBSERVE_PATH"\n    r["firstInstructionByteMatch"]=check_bytes((pc()&~1)-bias,bias)\n    if not r["firstInstructionByteMatch"]:raise ValueError("first instruction bytes")\n    save()')
    g=replace(g,'        visited.add(static);steps+=1',
              '        visited.add(static);steps+=1\n        r.update(stepsObserved=steps,uniqueInstructionLocations=len(visited),calls=calls)\n        if steps==1:save()')
    g=replace(g,'            calls.append(row)\n            after=',
              '            calls.append(row);save()\n            after=')
    g=replace(g,'            terms=termination_breaks() if mips and item.get("ordinal")==12 else []',
              '            terms=termination_breaks()')
    g=replace(g,'coarse(reg("a0")),','coarse(reg("a0" if mips else "r0")),')
    g=replace(g,'                        terms=[]\n                        gdb.execute("continue",to_string=True)',
              '                        terms=[]\n                        save()\n                        gdb.execute("continue",to_string=True)')
    # Preserve the debugger's existing natural exit report even when observation
    # stops early. Never treat a timed-out debugger as a natural exit.
    g=replace(g,'finally:save()','finally:\n    r["processExitObserved"]=bool(exited)\n    r["observedExitCode"]=exited[-1] if exited else None\n    save()')
    compile(s,"debug_startup.py","exec");compile(g,"guest_debug_script.py","exec")
    for n,v in (("debug_startup.py",s),("guest_debug_script.py",g)):
        b=v.encode();(directory/n).write_bytes(b);print("Adapter blob",n,blob(b))
    (directory/"debug_r110.py").write_bytes(P(__file__).read_bytes())

def selftest():
    from copy import deepcopy
    r={"shmTreatment":{"present":True,"sameUidProbe":"MAPPED_WRITE_READBACK","initiallyEmpty":True,"noFabricatedState":True},
       "sameUidLoggingProbe":"SUCCESS","loggingSocketRetired":True,"retirement":{"allNamespaceChildrenRetired":True},
       "traceAtByteLimit":False,"capture":{"receiveBudgetReached":False,"truncatedDatagrams":0,"replySent":False,"payloadPersisted":False},
       "debugger":{"stockCodeWitness":True,"mainEntryObserved":True,"actualMainIdentityVerified":True,
                   "firstInstructionByteMatch":True,"stepsObserved":4,"processExitObserved":False},
       "targetExitedBeforeRetirement":False,"targetExitCode":None}
    a=qualify(r)
    assert a["boundaryComplete"] and a["entryObserved"] and a["instructionPathObserved"] and not a["naturalLauncherExitAgreement"]
    e=deepcopy(r);e["debugger"].update(processExitObserved=True,observedExitCode=0);e.update(targetExitedBeforeRetirement=True,targetExitCode=0)
    assert qualify(e)["naturalLauncherExitAgreement"]
    e["targetExitCode"]=1;assert not qualify(e)["naturalLauncherExitAgreement"]
    a=deepcopy(r);a["debugger"].update(actualMainIdentityVerified=False,candidateMainPointerVerified=True)
    assert qualify(a)["instructionPathObserved"]
    for k,bad in (("stockCodeWitness",False),("mainEntryObserved",False),("firstInstructionByteMatch",False),("stepsObserved",0),("stepsObserved",True)):
        a=deepcopy(r);a["debugger"][k]=bad;assert not qualify(a)["instructionPathObserved"]
    for keys,bad in ((("shmTreatment","initiallyEmpty"),False),(("shmTreatment","sameUidProbe"),"ENOENT"),(("capture","payloadPersisted"),True),
                     (("retirement","allNamespaceChildrenRetired"),False),(("loggingSocketRetired",),False),(("traceAtByteLimit",),True)):
        a=deepcopy(r);v=a
        for k in keys[:-1]:v=v[k]
        v[keys[-1]]=bad
        assert not qualify(a)["boundaryComplete"]
    print("Debugger qualification controls: 15 passed")

def validate(path):
    r=json.loads(P(path).read_text());o=r["observation"];q=qualify(o)
    assert r["namespaceExitCode"]==0 and r["stockImageUnchanged"] is True and r["selectedComponentsUnchanged"] is True
    assert q==o["qualification"] and q["boundaryComplete"]
    assert r["nativeMesh"] is False and r["serviceReadyVerified"] is False
    d=o.get("debugger",{})
    print("Debugger fact summary:",json.dumps({"target":r["target"],"status":o["status"],"qualification":q,
        "debuggerStage":d.get("stage"),"debuggerErrorClass":d.get("errorClass"),"entryKind":d.get("entryKind"),
        "stepsObserved":d.get("stepsObserved"),"calls":len(d.get("calls",[])),"stopReason":d.get("stopReason"),
        "targetExitCode":o.get("targetExitCode"),"targetExitedBeforeRetirement":o.get("targetExitedBeforeRetirement")},sort_keys=True))

if __name__=="__main__":
    {"selftest":selftest,"augment":augment,"validate":validate}[sys.argv[1]](*sys.argv[2:])
