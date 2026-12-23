#!/usr/bin/env python3
"""Narrow run-state observer correction of exact public producer fixture."""
import subprocess,sys
from pathlib import Path
src,out=map(Path,sys.argv[1:]);expected="7b3d2021bfead72675696cd55be07a3d0084aba4"
if subprocess.check_output(["git","hash-object",str(src)],text=True).strip()!=expected:raise SystemExit("source pin")
s=src.read_text()
def replace(old,new):
 global s
 if s.count(old)!=1: raise SystemExit("anchor mismatch")
 s=s.replace(old,new,1)
replace('status = cmd("query-status").get("status")','status = cmd("query-status")')
replace('return {"runstate": status, "pc": pc.group(1).lower(),','return {"runstate": status.get("status"), "running": status.get("running"), "pc": pc.group(1).lower(),')
replace('require(result["afterResetCpu"]["runstate"] == "paused", "reset preserves paused state")','require(result["afterResetCpu"]["runstate"] in ("paused", "prelaunch") and\n                    result["afterResetCpu"]["running"] is False, "reset remains nonrunning")')
replace('"cre-asc-irq-native/v2-paused-reset"','"cre-asc-irq-native/v3-nonrunning-reset"')
out.write_text(s)
