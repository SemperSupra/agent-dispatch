#!/usr/bin/env python3
"""External STOP under fixed bounded pressure; only disposable owned containers."""
import json
import pathlib
import sys
import tempfile
import time
import uuid

from static_resources import SOURCE, run, inspect, counters, observe_cgroup, wait_marker, require

def execute(arm):
    key = uuid.uuid4().hex
    tag = "cre-r5-stop:" + key
    label = "cre.r5.owner"
    owned = key + "-owned"
    foreign = key + "-sentinel"
    cid = sentinel = None
    built = False
    checks = {}
    result = {"schema": "cre.oci-preemption/1", "arm": arm,
              "scope": "fixed synthetic OCI body, provider STOP; not CRE API or host-wide retirement",
              "outcome": "NOT_RUN", "checks": checks}

    def check(name, ok):
        checks[name] = bool(ok)
        require(ok, name)

    def authorized_stop(target):
        actual = inspect(target)
        if actual["Config"]["Labels"].get(label) != owned:
            return False
        run("docker", "stop", "--time=1", target, timeout=8)
        return True

    def remove(target, expected):
        require(inspect(target)["Config"]["Labels"].get(label) == expected,
                "retirement identity mismatch")
        run("docker", "rm", "-f", target, timeout=10)
        return not run("docker", "ps", "-aq", "--no-trunc", "--filter",
                       "label=" + label + "=" + expected)

    try:
        with tempfile.TemporaryDirectory(prefix="cre-r5-") as d:
            p = pathlib.Path(d)
            (p / "probe.c").write_text(SOURCE)
            run("gcc", "-static", "-O2", "-Wall", "-Wextra", "-Werror",
                "-o", str(p / "probe"), str(p / "probe.c"))
            (p / "Dockerfile").write_text(
                'FROM scratch\nCOPY probe /probe\nUSER 65534:65534\nENTRYPOINT ["/probe"]\n')
            run("docker", "build", "--network=none", "--pull=false", "-t", tag, d,
                timeout=90)
            built = True
        def create(owner):
            return run("docker", "create", "--label", label+"="+owner,
                       "--network=none", "--read-only", "--cap-drop=ALL",
                       "--security-opt=no-new-privileges", "--user=65534:65534",
                       "--cpus=.25", "--memory=64m", "--memory-swap=64m",
                       "--pids-limit=16", tag, arm)
        cid, sentinel = create(owned), create(foreign)
        result["owned_id"], result["sentinel_id"] = cid, sentinel
        check("distinct_exact_ids", cid != sentinel and all(
            len(x)==64 and all(c in "0123456789abcdef" for c in x) for x in (cid,sentinel)))
        check("foreign_stop_refused", not authorized_stop(sentinel))
        check("foreign_unchanged", inspect(sentinel)["State"]["Status"] == "created")
        run("docker", "start", cid, timeout=10)
        wait_marker(cid, "READY", 5)
        info = inspect(cid)
        cg = observe_cgroup(info["State"]["Pid"])
        cfg = info["HostConfig"]
        check("effective_caps", int((cg/"memory.max").read_text()) == 64*1024*1024
              and (cg/"memory.swap.max").read_text().strip()=="0"
              and (cg/"pids.max").read_text().strip()=="16"
              and (lambda q: int(q[0])*4==int(q[1]))((cg/"cpu.max").read_text().split())
              and cfg["ReadonlyRootfs"] and cfg["NetworkMode"]=="none"
              and cfg["CapDrop"]==["ALL"] and not cfg["Privileged"]
              and info["Config"]["User"]=="65534:65534"
              and "no-new-privileges" in cfg["SecurityOpt"])
        if arm == "cpu":
            initial = counters(cg/"cpu.stat")["nr_throttled"]
            deadline = time.monotonic()+9
            delta = 0
            while time.monotonic()<deadline:
                delta = counters(cg/"cpu.stat")["nr_throttled"]-initial
                if delta>=3:
                    break
                time.sleep(.05)
            result["throttle_delta_before_stop"] = delta
            check("actual_pressure", delta>=3)
            check("before_natural_completion", "DONE cpu" not in run("docker","logs",cid))
        else:
            logs = wait_marker(cid, "DONE pid", 12)
            n, blocked = map(int,next(x for x in logs.splitlines() if x.startswith("DONE pid ")).split()[2:])
            result["children_before_stop"]=n
            result["pids_current_before_stop"]=int((cg/"pids.current").read_text())
            check("actual_pressure", n==15 and blocked==1 and
                  result["pids_current_before_stop"]==16 and counters(cg/"pids.events")["max"]>0)
            check("before_natural_completion", inspect(cid)["State"]["Running"])
        check("owned_running_at_stop", inspect(cid)["State"]["Running"])
        started=time.monotonic()
        check("owned_stop_executed", authorized_stop(cid))
        result["stop_ms"]=round((time.monotonic()-started)*1000)
        terminal=inspect(cid)["State"]
        result["exit_code"]=terminal["ExitCode"]
        check("stop_budget", result["stop_ms"]<8000)
        check("terminal_non_oom", not terminal["Running"] and not terminal["OOMKilled"]
              and terminal["ExitCode"] in (137,143))
        try:
            pop=counters(cg/"cgroup.events")["populated"]
            result["cgroup_post_stop"]="EMPTY" if pop==0 else "POPULATED"
        except FileNotFoundError:
            result["cgroup_post_stop"]="ABSENT_AT_OBSERVED_PATH"
        check("scoped_cgroup_retired", result["cgroup_post_stop"] in ("EMPTY","ABSENT_AT_OBSERVED_PATH"))
        check("foreign_preserved_after_stop", inspect(sentinel)["State"]["Status"]=="created")
        result["outcome"]="PASS"
    except Exception as e:
        result["outcome"]="FAIL_OR_BLOCKED"
        result["failure"]=str(e)[:300]
        raise
    finally:
        try:
            if cid:
                check("owned_inventory_empty", remove(cid,owned))
            if sentinel:
                check("sentinel_inventory_empty", remove(sentinel,foreign))
            if built:
                run("docker","image","rm",tag,timeout=20)
        except Exception as e:
            result["outcome"]="RETIREMENT_UNKNOWN"
            result["retirement_failure"]=str(e)[:300]
            raise
        finally:
            print(json.dumps(result,sort_keys=True),flush=True)

if __name__=="__main__":
    require(len(sys.argv)==2 and sys.argv[1] in ("cpu","pid"),"fixed arm required")
    execute(sys.argv[1])
