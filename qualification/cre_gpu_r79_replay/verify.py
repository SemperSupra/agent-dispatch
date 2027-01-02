#!/usr/bin/env python3
"""Replay the exact public R78 native artifact without launching its executable."""
import copy
import hashlib
import io
import json
import pathlib
import re
import sys
import zipfile

PIN="14adf55b3bbb5391bdfa33d73c127c88621d484485080ded69b9c2c47cd32505"
BINARY="c8beed92e5e4457a2e3a92624f1ec3e8c0bd82f04629a07d63571c393cff42d2"
CHECKOUT="7f4185967a8c10e7d754b85cb00f83f82c6599e6"
S=0xd15ca4d0
ARM_NAMES=set("all_disabled bad_compare bad_qmd false_equal false_readonly false_unsigned legacy_default_off plain_pcas true_readonly true_small true_wrap".split())
META=set("""QEMU-LICENSE.txt binary-sha256.txt base-overlay.txt build-environment.txt build.log
configure.log donor-revision.txt donor.diff elf-header.txt executing-source.txt probe.log
r05-overlay.txt r78-overlay.txt source-sha256.txt qtest/result.json""".split())
MEMBER_NAMES=META | {f"qtest/{name}-{suffix}" for name in ARM_NAMES for suffix in ("device.log","qtest.json","qtest.stderr")}

def need(ok,message):
    if not ok: raise ValueError(message)
def sha(raw): return hashlib.sha256(raw).hexdigest()
def decode(raw):
    def pairs(xs):
        d={}
        for k,v in xs:
            need(k not in d,"duplicate JSON key")
            d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs)

def raw_pairs(stderr):
    lines=stderr.decode("utf-8").splitlines()
    need(lines[0]=="[I 0.000000] OPENED" and re.fullmatch(r"\[I \+\d+\.\d+\] CLOSED",lines[-1]),"terminal")
    records=[]
    last=-1
    pending=None
    for line in lines[1:-1]:
        m=re.fullmatch(r"\[([RS]) \+(\d+\.\d+)\] (.*)",line)
        if not m:
            # The known unkeyed fixture emits warnings before QTest begins.
            need(not records and pending is None and line.startswith("qemu-system-aarch64: No secret with id "),"unexpected raw log line")
            continue
        kind,stamp,payload=m.groups()
        # Decimal integer microseconds; no clock cross-calibration implied.
        tick=int(stamp.replace(".",""))
        need(tick>=last,"raw chronology")
        last=tick
        if kind=="R":
            need(pending is None,"overlapping requests")
            pending=payload
        else:
            need(pending is not None,"orphan reply")
            records.append({"command":pending,"response":payload})
            pending=None
    need(pending is None and len(records)>0,"incomplete capture")
    return records

def classify(name,rec,stderr,device):
    need(rec["label"]==name and rec["machine"]=="tegrax1" and rec["scope"]=="SOURCE_QEMU_QTEST_MODEL_ONLY","arm binding")
    pairs=raw_pairs(stderr)
    need(pairs==rec["qtest_events"],"raw vs structured disagreement")
    need(len(pairs)==(247 if name=="legacy_default_off" else 251),"event count")
    need(rec["qemu_exit"]==0 and rec["qtest_closed"] is True,"reported lifecycle")
    need(pairs[0]=={"command":"readl 0x57000000","response":"OK 0x0000000012b000a1"},"device identity")
    stage={}
    for i in range(1,len(pairs)-14,2):
        a,b=pairs[i:i+2]
        cmd=re.fullmatch(r"writel 0x([0-9a-f]{8}) 0x([0-9a-f]{8})",a["command"])
        need(cmd and a["response"]=="OK","staging write")
        address,value=map(lambda x:int(x,16),cmd.groups())
        need(address not in stage and 0x80000000<=address<0x8000b000,"unique staged RAM word")
        need(b=={"command":f"readl 0x{address:08x}","response":f"OK 0x{value:016x}"},"staging readback")
        stage[address]=value
    need(len(stage)==(116 if name=="legacy_default_off" else 118),"stage count")
    need(stage[0x80009ffc]==stage[0x8000a008]==stage[0x8000a00c]==S,"sentinel staging")
    # Explicit disabled BAR1 intervention, followed by enabled submission.
    pre=pairs[-14:-7]
    need([x["command"] for x in pre]==["writel 0x57800000 0x80080001",
        "writel 0x5800008c 0x00000001","readl 0x80007000","readl 0x8000a008",
        "writel 0x5800008c 0x00000000","writel 0x57002254 0x10000000",
        "writel 0x5800008c 0x00000001"],"submission chronology")
    need([x["response"] for x in pre]==["OK","OK","OK 0x0000000000000000",f"OK 0x{S:016x}","OK","OK","OK"],"disabled intervention")
    a,b=stage[0x8000a000],stage[0x8000a004]
    readonly=stage[0x80004038]==0x8000a5
    need(stage[0x80004038] in (0x8000a1,0x8000a5),"mapping profile")
    # Reconstruct the words independently of the reported model markers.
    addresses=(0x10,0x18,0x28,0x30,0x38)
    words=[stage[0x80009000+o]|(stage[0x80009004+o]<<32) for o in addresses if 0x80009004+o in stage]
    expected_words=[0xeed4200000070002,0xeed4200000470003,0x5b62038000370207,0x5c10000000300202,0xeedc200000800002]
    descriptor=stage[0x80008048]
    method=stage[0x8000601c]
    prefix=["descriptor_fetch va=0x5000"]
    fetches=[f"instruction_fetch va=0x{o+0x6000:x}" for o in addresses]
    loads=["executed_ldg va=0x7000","executed_ldg va=0x7004"]
    result=S
    if name=="legacy_default_off":
        need(words==[expected_words[0],expected_words[1],0x5c10000000370202,0xeedc200000870002],"legacy word stream")
        markers=prefix+fetches[:4]+loads+["executed_iadd va=0x6028","executed_stg va=0x7008"]
        result=(a+b)&0xffffffff
        classification="LEGACY_WRITE"
    elif name=="all_disabled" or method==0x800340ae:
        need(words==expected_words and descriptor==0x10017,"disabled input identity")
        markers=[]
        classification="DISABLED" if name=="all_disabled" else "NON_SIGNAL"
    elif descriptor==0x10016:
        need(words==expected_words and method==0x800340af,"descriptor control")
        markers=prefix+["refused_descriptor va=0x5000"]
        classification="DESCRIPTOR_REFUSED"
    elif words!=expected_words:
        need(words==expected_words[:2]+[expected_words[2]&0xffffffff00000000]+expected_words[3:],"opcode control")
        markers=prefix+fetches[:2]+["refused_opcode va=0x6028"]
        classification="OPCODE_REFUSED"
    else:
        need(descriptor==0x10017 and method==0x800340af,"positive launch shape")
        markers=prefix+fetches+loads
        if a>=b:
            markers+=["executed_isetp_false va=0x6028","skipped_iadd va=0x6030","skipped_stg va=0x6038"]
            classification="PREDICATE_SKIP"
        else:
            markers+=["executed_isetp_true va=0x6028","executed_iadd va=0x6030"]
            if readonly:
                markers+=["refused_stg va=0x7008"]
                classification="STORE_REFUSED"
            else:
                result=(a+b)&0xffffffff
                markers+=["executed_stg va=0x7008"]
                classification="WRITE"
    device_markers=[x.split("event=",1)[1] for x in device.decode().splitlines() if x.startswith("CRE_R05_NATIVE event=")]
    need(device_markers==markers==rec["qemu_device_markers"],"model marker/semantic disagreement")
    addresses=(0x80007000,0x80009ffc,0x8000a000,0x8000a004,0x8000a008,0x8000a00c,0x58000088)
    values=(0xbeefcafe,S,a,b,result,S,1)
    need(pairs[-7:]==[{"command":f"readl 0x{x:08x}","response":f"OK 0x{v:016x}"} for x,v in zip(addresses,values)],"post-submit independent readback")
    keys=("semaphore","before_guard","input_left","input_right","result","after_guard","gpfifo_get")
    need(rec["guest_ram_independent_readback"]==dict(zip(keys,values)),"readback receipt")
    return {"classification":classification,"result":result,"pairs":len(pairs),"left":a,"right":b,"readonly":readonly},stage

def refuse(fn):
    try: fn()
    except (ValueError,KeyError,IndexError,TypeError,UnicodeError): return True
    raise ValueError("mutated observation accepted")

def main(path):
    raw=pathlib.Path(path).read_bytes()
    need(len(raw)==93348 and sha(raw)==PIN,"archive pin")
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(len(z.namelist())==48 and set(z.namelist())==MEMBER_NAMES and z.testzip() is None,"exact members and CRC")
        need(sum(x.file_size for x in z.infolist())<8*1024*1024,"bounded archive")
        m={name:z.read(name) for name in MEMBER_NAMES}
    need(m["executing-source.txt"].decode().strip()==CHECKOUT and m["binary-sha256.txt"].decode().split()[0]==BINARY,"reported source/executable")
    receipt=decode(m["qtest/result.json"])
    need(receipt["binary_sha256"]==BINARY and receipt["native_r75"]=="NOT_RUN" and receipt["guest_driver"] is False
         and receipt["physical_gpu"] is False and receipt["live_cre_admission"] is False,"scope")
    need(set(receipt["arms"])==ARM_NAMES,"arm set")
    inputs={};results={};stages={}
    for name in sorted(ARM_NAMES):
        root=f"qtest/{name}"
        record,stderr,device=(m[root+s] for s in ("-qtest.json","-qtest.stderr","-device.log"))
        arm=receipt["arms"][name]
        need(sha(record)==arm["trace_sha256"] and sha(stderr)==arm["stderr_sha256"],"per-arm digests")
        rec=decode(record)
        results[name],stages[name]=classify(name,rec,stderr,device)
        need(results[name]["result"]==arm["result"] and results[name]["pairs"]==arm["event_count"]
             and rec["qemu_device_markers"]==arm["markers"],"summary reconciliation")
        inputs[name]=(rec,stderr,device)
    def delta(a,b):
        x,y=stages[a],stages[b]
        return sorted(k for k in x.keys()|y.keys() if x.get(k)!=y.get(k))
    # These are observed single-factor differences in staged words, not
    # claims about unseen environment settings or cross-run process identity.
    comparisons=[
        ("true_small","true_readonly",[0x80004038],"mapping_permission"),
        ("true_small","false_unsigned",[0x8000a000],"left_operand"),
        ("true_readonly","false_readonly",[0x8000a000],"left_operand_readonly"),
        ("true_small","bad_compare",[0x80009028],"opcode"),
        ("true_small","bad_qmd",[0x80008048],"descriptor"),
        ("true_small","plain_pcas",[0x8000601c],"submission_method"),
        ("true_small","all_disabled",[],"identical_staging_reported_mode_difference"),
    ]
    contrasts=[]
    for a,b,expected,factor in comparisons:
        need(delta(a,b)==expected,"intervention stage delta")
        contrasts.append({"first":a,"second":b,"factor":factor,"changed_staged_words":len(expected),
                          "first_outcome":results[a]["classification"],"second_outcome":results[b]["classification"]})
    r,s,d=inputs["true_small"]
    changed=copy.deepcopy(r);changed["qtest_events"][-3]["response"]=f"OK 0x{S:016x}"
    missing=copy.deepcopy(r);missing["qtest_events"].pop(3)
    swapped=inputs["true_readonly"][2]
    control={
        "forged_structured_result":refuse(lambda:classify("true_small",changed,s,d)),
        "missing_structured_exchange":refuse(lambda:classify("true_small",missing,s,d)),
        "truncated_terminal":refuse(lambda:classify("true_small",r,b"\n".join(s.splitlines()[:-1]),d)),
        "foreign_device_markers":refuse(lambda:classify("true_small",r,s,swapped)),
        "wrong_arm_identity":refuse(lambda:classify("true_wrap",r,s,d)),
        "unpaired_raw_request":refuse(lambda:classify("true_small",r,s.replace(b"[S +",b"[R +",1),d)),
    }
    out={"classification":"PASS","scope":"retained R78 QTest log plus model marker replay",
         "archive_sha256":PIN,"binary_sha256_reported":BINARY,"binary_bytes_retained":False,
         "arms":results,"total_pairs":sum(x["pairs"] for x in results.values()),
         "paired_stage_contrasts":contrasts,"controls":control,
         "process_incarnation_authenticated":False,"cross_log_clock_calibrated":False,
         "native_r75":"NOT_RUN","guest_driver":False,"physical_gpu":False}
    print(json.dumps(out,indent=2,sort_keys=True))
if __name__=="__main__":
    main(sys.argv[1])
