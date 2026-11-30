#!/usr/bin/env python3
"""Observe a delegated child with a looser local quota under a capped parent."""
import json
import os
import pathlib
import subprocess
import sys
import time

from static_resources import counters, observe_cgroup, require

def execute(unit):
    checks = {}
    receipt = {"schema":"cre.cpu-hierarchy/1","checks":checks,
               "scope":"one transient delegated cgroup-v2 unit; CPU only",
               "outcome":"BLOCKED_OR_FAIL"}
    def check(name, ok):
        checks[name]=bool(ok)
        require(ok,name)
    child = supervisor = proc = None
    try:
        check("nonroot",os.getuid()!=0)
        root=observe_cgroup(os.getpid())
        check("exact_transient_unit",root.name==unit and root.parent.name=="system.slice"
              and unit.startswith("cre-r5-hierarchy-") and unit.endswith(".service"))
        check("controller_present","cpu" in (root/"cgroup.controllers").read_text().split())
        q,p=map(int,(root/"cpu.max").read_text().split())
        check("parent_quarter_cpu",q*4==p)
        supervisor=root/"observer"
        child=root/"workload"
        supervisor.mkdir()
        (supervisor/"cgroup.procs").write_text(str(os.getpid()))
        check("parent_no_internal_processes",not (root/"cgroup.procs").read_text().strip())
        (root/"cgroup.subtree_control").write_text("+cpu")
        child.mkdir()
        (child/"cpu.max").write_text("100000 100000")
        check("child_looser_quota",(child/"cpu.max").read_text().split()==["100000","100000"])
        before=counters(root/"cpu.stat")
        cb=counters(child/"cpu.stat")
        def move():
            (child/"cgroup.procs").write_text(str(os.getpid()))
        code="import time; end=time.monotonic()+4; n=0\nwhile time.monotonic()<end: n+=1\nassert n>0"
        start=time.monotonic()
        proc=subprocess.Popen([sys.executable,"-I","-S","-c",code],preexec_fn=move)
        check("child_bound_to_expected_group",observe_cgroup(proc.pid)==child)
        check("child_completed",proc.wait(timeout=12)==0)
        elapsed=time.monotonic()-start
        after=counters(root/"cpu.stat")
        ca=counters(child/"cpu.stat")
        receipt["wall_ms"]=round(elapsed*1000)
        receipt["parent_throttled_delta"]=after["nr_throttled"]-before["nr_throttled"]
        receipt["parent_cpu_usec"]=after["usage_usec"]-before["usage_usec"]
        receipt["child_cpu_usec"]=ca["usage_usec"]-cb["usage_usec"]
        check("actual_parent_throttling",receipt["parent_throttled_delta"]>0)
        check("child_consumed_cpu",receipt["child_cpu_usec"]>0)
        check("parent_effective_ceiling",receipt["parent_cpu_usec"]/(elapsed*1e6)<0.40)
        check("child_cgroup_empty",counters(child/"cgroup.events")["populated"]==0)
        child.rmdir()
        child=None
        receipt["outcome"]="PASS"
    except Exception as e:
        receipt["failure"]=str(e)[:300]
        raise
    finally:
        try:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            if child is not None:
                child.rmdir()
        finally:
            print(json.dumps(receipt,sort_keys=True),flush=True)

if __name__=="__main__":
    require(len(sys.argv)==2,"expected transient unit identity")
    execute(sys.argv[1])
