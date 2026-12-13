#!/usr/bin/env python3
"""Independent receipt consistency checks, not independent runtime observation."""
import json
import sys
r=json.load(open(sys.argv[1],encoding="utf-8"))
if r["outcome"]=="NOT_RUN":
    assert r.get("reason") and not r["cases"]
    print("NATIVE_PROTECTOR_NOT_RUN",r["reason"])
    raise SystemExit(0)
assert r["outcome"]=="PASS" and int(r["abi_probe"]["stdout"])>=3
cases=r["cases"]
assert len(cases)==27 and len({(c["block"],c["mode"],c["target"]) for c in cases})==27
assert {c["block"] for c in cases}=={0,1,2}
for c in cases:
    assert c["mode"] in ("baseline","deny","replay")
    assert c["target"] in ("allowed","protected","sentinel")
    allow=c["target"]!="sentinel" and (c["mode"]!="deny" or c["target"]=="allowed")
    assert c["expected_allow"] is allow and c["observed"] and c["oracle_match"]
    assert c["exit"]==(0 if allow else 1)
    assert c["trace"] and ("O_WRONLY" in c["trace"])
    assert ("EACCES" not in c["trace"]) if allow else ("EACCES" in c["trace"])
    assert c["after"]=={n:"updated\n" if allow and n==c["target"] else "original\n"
                       for n in ("allowed","protected","sentinel")}
    assert c["wall_ns"]>0 and c["max_rss_kib"]>=0 and c["trace_bytes"]>0
print("NATIVE_PROTECTOR_AUDIT_PASS",len(cases))
for mode in ("baseline","deny","replay"):
    rows=[c for c in cases if c["mode"]==mode]
    print(mode, "cases",len(rows),"allows",sum(c["expected_allow"] for c in rows),
          "wall_ns",sum(c["wall_ns"] for c in rows),"trace_bytes",sum(c["trace_bytes"] for c in rows))
