#!/usr/bin/env python3
"""Bounded hierarchy tests in a disposable, nonroot delegated runner unit."""
import json
import os
import selectors
import subprocess
import sys
import time

from static_resources import counters, observe_cgroup, require

def execute(unit, arm):
    result={"schema":"cre.resource-hierarchy/1","arm":arm,"outcome":"BLOCKED_OR_FAIL",
            "scope":"one transient delegated cgroup-v2 unit, not arbitrary actor isolation",
            "checks":{}}
    checks=result["checks"]
    def check(k,ok):
        checks[k]=bool(ok)
        require(ok,k)
    child=proc=None
    try:
        check("nonroot",os.getuid()!=0)
        root=observe_cgroup(os.getpid())
        check("exact_unit",root.name==unit and root.parent.name=="system.slice"
              and unit.startswith("cre-r6-hierarchy-") and unit.endswith(".service"))
        check("parent_limits",(root/"memory.max").read_text().strip()==str(64*1024*1024)
              and (root/"memory.swap.max").read_text().strip()=="0"
              and (root/"pids.max").read_text().strip()=="16")
        # Nonmutating authorization check: no writes even on unexpected open success.
        for name in ("cpu.max","memory.max","pids.max"):
            try:
                fd=os.open(root/name,os.O_WRONLY|os.O_CLOEXEC)
            except PermissionError:
                denied=True
            else:
                os.close(fd)
                denied=False
            check("parent_write_open_denied_"+name,denied)
        controller="memory" if arm=="memory" else "pids"
        check("controller_present",controller in (root/"cgroup.controllers").read_text().split())
        observer=root/"observer"
        observer.mkdir()
        (observer/"cgroup.procs").write_text(str(os.getpid()))
        check("parent_no_internal_processes",not (root/"cgroup.procs").read_text().strip())
        (root/"cgroup.subtree_control").write_text("+"+controller)
        child=root/"workload"
        child.mkdir()
        def move():
            (child/"cgroup.procs").write_text(str(os.getpid()))
        if arm=="memory":
            (child/"memory.max").write_text(str(128*1024*1024))
            check("child_looser_limit",(child/"memory.max").read_text().strip()==str(128*1024*1024))
            before=counters(root/"memory.events")
            code="import time; time.sleep(.5); x=bytearray(96*1024*1024); print('UNEXPECTED_ALLOCATION',flush=True)"
            proc=subprocess.Popen([sys.executable,"-I","-S","-c",code],preexec_fn=move,
                                  stdout=subprocess.PIPE,text=True)
            check("child_bound",observe_cgroup(proc.pid)==child)
            out,_=proc.communicate(timeout=15)
            after=counters(root/"memory.events")
            result["child_exit"]=proc.returncode
            result["parent_oom_kill_delta"]=after["oom_kill"]-before["oom_kill"]
            check("parent_oom_kill",proc.returncode==-9 and result["parent_oom_kill_delta"]>0
                  and "UNEXPECTED_ALLOCATION" not in out)
            check("parent_preserved",os.getuid()!=0 and (root/"memory.max").read_text().strip()==str(64*1024*1024))
        else:
            (child/"pids.max").write_text("32")
            check("child_looser_limit",(child/"pids.max").read_text().strip()=="32")
            before=counters(root/"pids.events")
            code="""import os,time,errno,signal
kids=[]; denied=False
try:
    time.sleep(.5)
    for i in range(20):
        try:
            p=os.fork()
        except OSError as e:
            if e.errno!=errno.EAGAIN: raise
            denied=True; break
        if p==0:
            time.sleep(8); os._exit(0)
        kids.append(p)
    print(f'READY {len(kids)} {int(denied)}',flush=True)
    time.sleep(2)
finally:
    for p in kids:
        try: os.kill(p,signal.SIGTERM)
        except ProcessLookupError: pass
    for p in kids: os.waitpid(p,0)
"""
            proc=subprocess.Popen([sys.executable,"-I","-S","-c",code],preexec_fn=move,
                                  stdout=subprocess.PIPE,text=True)
            check("child_bound",observe_cgroup(proc.pid)==child)
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout,selectors.EVENT_READ)
                require(bool(sel.select(timeout=12)),"pid readiness timeout")
                parts=proc.stdout.readline().split()
            require(len(parts)==3 and parts[0]=="READY","invalid readiness")
            n,blocked=map(int,parts[1:])
            result["child_forks"]=n
            result["parent_pids_current"]=int((root/"pids.current").read_text())
            result["child_pids_current"]=int((child/"pids.current").read_text())
            after=counters(root/"pids.events")
            result["parent_pids_max_delta"]=after["max"]-before["max"]
            check("actual_parent_pid_denial",n==14 and blocked==1
                  and result["parent_pids_current"]==16 and result["child_pids_current"]==15
                  and result["parent_pids_max_delta"]>0)
            check("child_completed",proc.wait(timeout=12)==0)
        check("child_empty",counters(child/"cgroup.events")["populated"]==0)
        child.rmdir()
        child=None
        result["outcome"]="PASS"
    except Exception as exc:
        result["failure"]=str(exc)[:300]
        raise
    finally:
        try:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            if child is not None and child.exists():
                child.rmdir()
        finally:
            print(json.dumps(result,sort_keys=True),flush=True)

if __name__=="__main__":
    require(len(sys.argv)==3 and sys.argv[2] in ("memory","pid"),"fixed arm required")
    execute(sys.argv[1],sys.argv[2])
