#!/usr/bin/env python3
"""Original bounded synthetic FECS evidence guard. Not a live trace collector.
An independent caller must establish the provenance of the admitted operation
and observations; this experiment checks consistency, not authentication.
"""
import copy
import hashlib
import itertools
import json
import struct
import sys
import pathlib

MAGIC=0x600dbeef
RING=1024
ACKS=(2,10,11,12,13)
MASK=(1<<56)-1

def need(ok,message):
    if not ok: raise ValueError(message)
def uint(x,bits):
    return type(x) is int and 0<=x<1<<bits
def decode(raw):
    need(type(raw) is bytes and len(raw)==128,"record length")
    lo,hi,cid,ptr,nid,nptr,*words=struct.unpack("<6I13Q",raw)
    need(hi==MAGIC,"record validity")
    # magic_lo is NOT treated as a monotonic producer sequence.
    events=[]
    for w in words:
        tag=w>>56
        tick=w&MASK
        if tag in (0,255):
            # Narrow synthetic padding rule; not a claim about all firmware.
            need(tick==0,"fixture padding")
            continue
        need(tag in (1,3,4,5,*ACKS),"unknown event")
        events.append((tag,tick))
    return (cid,ptr,nid,nptr),events

def check(admission,observation):
    """Admit only the narrow, fully observed one-transition fixture.
    Never promote an incomplete or contradictory capture to a successful
    context switch. No live permission, causal proof or physical equivalence.
    """
    try:
        for k in ("run","operation","epoch","capture"):
            need(type(admission[k]) is str and admission[k] and observation[k]==admission[k],"identity "+k)
        for k in ("old_generation","new_generation"):
            need(uint(admission[k],64) and observation[k]==admission[k] and uint(observation[k],64),"generation "+k)
        need(observation["loss_count"]==0 and uint(observation["loss_count"],64),"loss")
        need(observation["counter_available"] is True and observation["clock_calibrated"] is False,"fixture scope")
        # Independent collector counters required for this synthetic one-record
        # fixture. Equal ring indices alone cannot distinguish empty/full.
        before,after=observation["producer_before"],observation["producer_after"]
        need(uint(before,64) and uint(after,64) and after==before+1,"producer interval")
        slot=admission["slot"]
        need(uint(slot,10) and before%RING==slot,"slot identity")
        need(observation["ring_read"]==slot and observation["ring_write"]==after%RING
             and uint(observation["ring_read"],10) and uint(observation["ring_write"],10),"ring window")
        raw=observation["record_first"]
        need(type(observation["record_second"]) is bytes and raw==observation["record_second"],"unstable capture")
        ids,events=decode(raw)
        expected=tuple(admission[k] for k in ("old_id","old_ptr","new_id","new_ptr"))
        need(all(uint(x,32) and x!=0 for x in expected) and ids==expected,"record identity")
        need(observation["independent_before"]==expected[:2] and
             observation["independent_after"]==expected[2:],"independent context readback")
        tags=[x[0] for x in events]
        need(len(tags)==5 and tags[0]==1 and tags[1] in ACKS and tags[2:]==[3,4,5],"event sequence")
        ticks=[x[1] for x in events]
        need(all(a<b for a,b in zip(ticks,ticks[1:])),"timestamp order or wrap ambiguity")
        need(observation["complete"] is True,"capture incomplete")
        return {"classification":"CONSISTENT_SYNTHETIC_TRANSITION",
                "record_sha256":hashlib.sha256(raw).hexdigest(),
                "tags":tags,"raw_tick_span":ticks[-1]-ticks[0],
                "authenticated_provenance":False,"causation_proven":False}
    except (ValueError,TypeError,KeyError,IndexError,struct.error):
        return {"classification":"UNKNOWN","authenticated_provenance":False,"causation_proven":False}

def specimen(slot,ack,start,swap):
    old,new=((7,0x100),(8,0x200)) if not swap else ((8,0x200),(7,0x100))
    a={"run":"synthetic-run","operation":"switch-1","epoch":"reset-1","capture":"sample-1",
       "slot":slot,"old_generation":12,"new_generation":19,
       "old_id":old[0],"old_ptr":old[1],"new_id":new[0],"new_ptr":new[1]}
    words=[(t<<56)|(start+i) for i,t in enumerate((1,ack,3,4,5))]
    raw=struct.pack("<6I13Q",0,MAGIC,*old,*new,*words,*([255<<56]*8))
    o={k:a[k] for k in ("run","operation","epoch","capture","old_generation","new_generation")}
    o.update(loss_count=0,counter_available=True,clock_calibrated=False,
             producer_before=RING+slot,producer_after=RING+slot+1,
             ring_read=slot,ring_write=(slot+1)%RING,record_first=raw,record_second=raw,
             independent_before=old,independent_after=new,complete=True)
    return a,o

def modify_word(o,index,word):
    b=bytearray(o["record_first"]);struct.pack_into("<Q",b,24+8*index,word)
    o["record_first"]=o["record_second"]=bytes(b)
def main(path):
    positives=0
    for args in itertools.product((0,1,1023),ACKS,(0,1000,MASK-5),(False,True)):
        a,o=specimen(*args)
        need(check(a,o)["classification"]=="CONSISTENT_SYNTHETIC_TRANSITION","positive")
        positives+=1
    a,o=specimen(1023,2,1000,False)
    controls={}
    def test(name,mutate):
        bad=copy.deepcopy(o);mutate(bad)
        need(check(a,bad)["classification"]=="UNKNOWN","negative "+name)
        controls[name]=True
    for k,v in (("run","foreign"),("operation","foreign"),("epoch","reset-2"),
                ("capture","replayed"),("old_generation",11),("new_generation",18),
                ("loss_count",1),("counter_available",False),("clock_calibrated",True),
                ("producer_after",o["producer_before"]+1024),
                ("ring_read",1024),("ring_write",1),
                ("record_second",o["record_second"][:-1]),
                ("independent_before",(9,0x100)),("independent_after",(8,0x300)),
                ("complete",False)):
        test(k,lambda b,k=k,v=v:b.update({k:v}))
    test("missing_identity",lambda b:b.pop("epoch"))
    test("invalid_magic",lambda b:b.update(record_first=b"\0"*128,record_second=b"\0"*128))
    test("missing_save",lambda b:modify_word(b,2,255<<56))
    test("duplicate_ack",lambda b:modify_word(b,2,(2<<56)|1002))
    test("unknown_tag",lambda b:modify_word(b,2,(42<<56)|1002))
    test("reversed_time",lambda b:modify_word(b,4,(5<<56)|999))
    test("clock_wrap",lambda b:modify_word(b,4,5<<56))
    test("forged_identity",lambda b:b.update(record_first=b["record_first"][:8]+struct.pack("<I",9)+b["record_first"][12:],
                                              record_second=b["record_second"][:8]+struct.pack("<I",9)+b["record_second"][12:]))
    result={"classification":"PASS","scope":"original synthetic evidence consistency guard only",
            "positives":positives,"negative_controls":controls,
            "actual_firmware_executed":False,"live_trace_capture":False,
            "authenticated_provenance":False,"causation_proven":False}
    pathlib.Path(path).write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("R83_FECS_GUARD",json.dumps(result,sort_keys=True))
if __name__=="__main__":main(sys.argv[1])
