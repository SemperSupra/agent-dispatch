#!/usr/bin/env python3
"""Observer-only follow-on: follow bounded file-backed ARM entry control flow."""
import hashlib,json,pathlib,sys
P=pathlib.Path
PIN="5c5978e885e87460694049a509dd1c545efceec5"
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def replace(s,a,b):
    if s.count(a)!=1:raise ValueError("source context mismatch")
    return s.replace(a,b)
def augment(path):
    path=P(path);raw=path.read_bytes()
    if blob(raw)!=PIN:raise ValueError("source pin mismatch")
    s=raw.decode()
    s=replace(s,'        while nentry<64 and not exited:', '''        r["entryCrossRegionCount"]=0
        r["entryExternalTransferObserved"]=False
        r["entryBoundedPathWitness"]=False
        r["entryCandidateBasis"]="NONE"
        explicit_call=False
        while nentry<192 and not exited:''')
    old='''            if not entry_base<=loc<entry_base+128:
                r["entryLeftBoundedRange"]=True
                save()
                raise ValueError("entry left bounded range")
            asm,n=read_insn();op,args=opof(asm)
            nentry+=1
            matched=check_bytes(loc,bias)
            r["entryStepsObserved"]=nentry
            r["entryStepHistory"].append({"instructionLength":n,"thumb":bool(reg("cpsr")&32),
                "bytesMatched":matched,"callInstruction":iscall(op),"staticWaypoint":loc==ec})
            if loc==ec:r["staticEntryCallWaypointObserved"]=True
            save()
            if not matched:raise ValueError("entry instruction bytes")
            if iscall(op):break
            gdb.execute("stepi",to_string=True)
            if exited:
                r["entryExitedDuringStep"]=True
                save()
                raise ValueError("exit while stepping entry")'''
    new='''            if not in_exec(loc):
                r["entryLeftBoundedRange"]=True
                r["entryExternalTransferObserved"]=True
                r["entryExternalObjectRole"]=object_role(pc())
                raw_symbol=gdb.execute("info symbol "+hex(pc()),to_string=True).strip()
                symbol=raw_symbol.split(" + ")[0].split(" in section ")[0].split("@")[0]
                standard=symbol in ("__libc_start_main","__uClibc_main")
                r["entryExternalSymbolClass"]="STANDARD_PROCESS_ENTRY" if standard else "UNCLASSIFIED"
                candidate=(reg("r0")&~1)-bias
                r["externalR0FileByteMatch"]=bool(in_exec(candidate) and check_bytes(candidate,bias))
                save()
                if standard and r["externalR0FileByteMatch"]:
                    r["entryCandidateBasis"]="STANDARD_ENTRY_SYMBOL_AND_EXECUTABLE_POINTER"
                    break
                raise ValueError("external region not source qualified")
            if not entry_base<=loc<entry_base+128:r["entryLeftBoundedRange"]=True
            asm,n=read_insn();op,args=opof(asm)
            nentry+=1
            matched=n in (2,4) and check_bytes(loc,bias,n)
            mode=bool(reg("cpsr")&32)
            transfer=iscall(op) or op in ("b","bx","cbz","cbnz") or (op.startswith("b") and len(op)<=4)
            row={"instructionLength":n,"thumb":mode,"bytesMatched":matched,
                 "callInstruction":iscall(op),"staticWaypoint":loc==ec,
                 "transferCandidate":bool(transfer),"insideInitialRegion":entry_base<=loc<entry_base+128}
            r["entryStepsObserved"]=nentry
            r["entryStepHistory"].append(row)
            if loc==ec:r["staticEntryCallWaypointObserved"]=True
            if matched:r["entryBoundedPathWitness"]=True
            save()
            if not matched:raise ValueError("entry instruction bytes")
            before=pc()&~1
            gdb.execute("stepi",to_string=True)
            if exited:
                r["entryExitedDuringStep"]=True
                save()
                raise ValueError("exit while stepping entry")
            after=pc()&~1
            if after==before+n:row["nextClass"]="SEQUENTIAL"
            elif in_exec(after-bias):row["nextClass"]="IN_IMAGE_TRANSFER"
            else:row["nextClass"]="EXTERNAL_TRANSFER"
            if entry_base<=loc<entry_base+128 and not entry_base<=after-bias<entry_base+128:
                r["entryCrossRegionCount"]+=1
            row["nextThumb"]=bool(reg("cpsr")&32)
            explicit_call=iscall(op)
            save()'''
    s=replace(s,old,new)
    s=replace(s,'        r["entryCallObserved"]=True','        r["entryCallObserved"]=explicit_call\n        r["entryProcessEntryTransferObserved"]=r["entryCandidateBasis"]!="NONE"')
    compile(s,str(path),"exec");path.write_text(s)
    print("ARM continuation adapter blob:",blob(path.read_bytes()))

def validate(path):
    r=json.loads(P(path).read_text());o=r["observation"];d=o.get("debugger",{});q=o["qualification"]
    assert r["namespaceExitCode"]==0 and r["stockImageUnchanged"] is True and r["selectedComponentsUnchanged"] is True
    assert q["boundaryComplete"] is True and q["nativeMeshVerified"] is False
    rows=d.get("entryStepHistory",[])
    assert len(rows)<=192
    print("ARM continuation summary:",json.dumps({"target":r["target"],"status":o["status"],"qualification":q,
        "debugger":d,"entryHistoryCount":len(rows),"verifiedInstructionCount":sum(x.get("bytesMatched") is True for x in rows)},sort_keys=True))
if __name__=="__main__":{"augment":augment,"validate":validate}[sys.argv[1]](*sys.argv[2:])
