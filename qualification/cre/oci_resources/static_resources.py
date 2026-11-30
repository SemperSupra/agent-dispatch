#!/usr/bin/env python3
"""Fixed public-safe resource-pressure qualification; not a general sandbox."""
import argparse
import json
import pathlib
import subprocess
import tempfile
import time
import uuid

SOURCE = r"""
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) exit(2);
    return t.tv_sec + t.tv_nsec / 1e9;
}
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("READY");
    sleep(4); /* allow an external observer to sample effective controls */
    if (!strcmp(argv[1], "cpu")) {
        volatile uint64_t n = 0;
        double end = now() + 4;
        while (now() < end) ++n;
        printf("DONE cpu %llu\n", (unsigned long long)n);
        sleep(5);
        return n == 0;
    }
    if (!strcmp(argv[1], "pid")) {
        pid_t children[20];
        int n = 0, blocked = 0;
        for (int i = 0; i < 20; ++i) {
            pid_t p = fork();
            if (!p) { sleep(8); _exit(0); }
            if (p < 0) { blocked = errno == EAGAIN; break; }
            children[n++] = p;
        }
        printf("DONE pid %d %d\n", n, blocked);
        sleep(4);
        for (int i = 0; i < n; ++i) {
            kill(children[i], SIGTERM);
            waitpid(children[i], NULL, 0);
        }
        return !(blocked && n > 0 && n <= 15);
    }
    size_t mib;
    if (!strcmp(argv[1], "memory-small")) mib = 8;
    else if (!strcmp(argv[1], "memory-pressure")) mib = 96;
    else return 2;
    size_t size = mib * 1024 * 1024;
    volatile unsigned char *p = malloc(size);
    if (!p) return 3; /* allocation failure is NOT a provider OOM witness */
    for (size_t i = 0; i < size; i += 4096) p[i] = 42;
    printf("DONE memory %zu\n", mib);
    sleep(2);
    free((void *)p);
    return 0;
}
"""

def run(*args, timeout=30):
    return subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout).stdout.strip()

def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)

def inspect(cid):
    items = json.loads(run("docker", "inspect", cid, timeout=5))
    require(len(items) == 1 and items[0]["Id"] == cid, "provider identity mismatch")
    return items[0]

def counters(path):
    return {k: int(v) for k, v in (line.split() for line in path.read_text().splitlines())}

def observe_cgroup(pid):
    root = pathlib.Path("/sys/fs/cgroup").resolve()
    entries = pathlib.Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    paths = [line[3:] for line in entries if line.startswith("0::")]
    require(len(paths) == 1 and paths[0] != "/", "effective cgroup v2 unavailable")
    path = (root / paths[0].lstrip("/")).resolve()
    require(path.is_relative_to(root) and path != root, "invalid cgroup scope")
    return path

def wait_marker(cid, marker, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        logs = run("docker", "logs", cid, timeout=5)
        if marker in logs.splitlines() or any(x.startswith(marker + " ") for x in logs.splitlines()):
            return logs
        if not inspect(cid)["State"]["Running"]:
            raise RuntimeError("workload stopped before expected marker")
        time.sleep(.15)
    raise RuntimeError("marker deadline expired")

def execute(arm):
    key = uuid.uuid4().hex
    label = "cre.resource.fixture=" + key
    tag = "cre-resource-fixture:" + key
    cid = None
    built = False
    receipt = {"schema": "cre.static-resource-qualification/1", "arm": arm,
               "scope": "fixed synthetic OCI body; not hierarchical or hostile isolation",
               "outcome": "NOT_RUN", "checks": {}}
    checks = receipt["checks"]
    def check(name, value):
        checks[name] = bool(value)
        require(value, name)
    try:
        with tempfile.TemporaryDirectory(prefix="cre-resource-") as d:
            path = pathlib.Path(d)
            (path / "probe.c").write_text(SOURCE)
            run("gcc", "-static", "-O2", "-Wall", "-Wextra", "-Werror", "-o",
                str(path / "probe"), str(path / "probe.c"))
            (path / "Dockerfile").write_text(
                'FROM scratch\nCOPY probe /probe\nUSER 65534:65534\nENTRYPOINT ["/probe"]\n')
            run("docker", "build", "--network=none", "--pull=false", "-t", tag, d,
                timeout=90)
            built = True
        cid = run("docker", "create", "--label", label, "--name", "cre-resource-" + key,
                  "--network=none", "--read-only", "--cap-drop=ALL",
                  "--security-opt=no-new-privileges", "--user=65534:65534",
                  "--cpus=.25", "--memory=64m", "--memory-swap=64m",
                  "--pids-limit=16", tag, arm)
        require(len(cid) == 64 and all(c in "0123456789abcdef" for c in cid),
                "unexpected provider container identity")
        receipt["container_id"] = cid
        run("docker", "start", cid, timeout=10)
        wait_marker(cid, "READY", 5)
        before = inspect(cid)
        cfg = before["HostConfig"]
        check("provider_identity_running", before["State"]["Running"] and
              before["Config"]["Labels"].get("cre.resource.fixture") == key)
        check("provider_config", cfg["NanoCpus"] == 250000000 and
              cfg["Memory"] == 64 * 1024 * 1024 and cfg["MemorySwap"] == cfg["Memory"] and
              cfg["PidsLimit"] == 16 and cfg["ReadonlyRootfs"] and
              cfg["NetworkMode"] == "none" and cfg["CapDrop"] == ["ALL"] and
              "no-new-privileges" in cfg["SecurityOpt"] and
              before["Config"]["User"] == "65534:65534" and not cfg["Privileged"])
        cg = observe_cgroup(before["State"]["Pid"])
        quota, period = (cg / "cpu.max").read_text().split()
        check("effective_cpu_cap", quota != "max" and int(quota) * 4 == int(period))
        check("effective_ram_cap", int((cg / "memory.max").read_text()) == 64 * 1024 * 1024)
        check("effective_swap_cap", (cg / "memory.swap.max").read_text().strip() == "0")
        check("effective_pid_cap", (cg / "pids.max").read_text().strip() == "16")
        if arm == "cpu":
            start = counters(cg / "cpu.stat")
            wait_marker(cid, "DONE cpu", 15)
            end = counters(cg / "cpu.stat")
            receipt["cpu_throttled_delta"] = end["nr_throttled"] - start["nr_throttled"]
            receipt["cpu_throttled_usec_delta"] = end["throttled_usec"] - start["throttled_usec"]
            check("actual_throttling", receipt["cpu_throttled_delta"] > 0 and
                  receipt["cpu_throttled_usec_delta"] > 0)
        elif arm == "pid":
            start = counters(cg / "pids.events")
            log = wait_marker(cid, "DONE pid", 12)
            end = counters(cg / "pids.events")
            line = next(x for x in log.splitlines() if x.startswith("DONE pid "))
            n, blocked = map(int, line.split()[2:])
            receipt["forked_children"] = n
            receipt["pids_max_delta"] = end["max"] - start["max"]
            check("actual_pid_denial", 0 < n <= 15 and blocked == 1 and
                  receipt["pids_max_delta"] > 0)
            check("effective_pid_count", 0 < int((cg / "pids.current").read_text()) <= 16)
        # Host supervisor remains independently callable while the finite body is alive.
        if arm in ("cpu", "pid"):
            t = time.monotonic()
            check("supervisor_responsive", inspect(cid)["State"]["Running"])
            receipt["supervisor_observation_ms"] = round((time.monotonic() - t) * 1000)
        exit_code = int(run("docker", "wait", cid, timeout=25))
        after = inspect(cid)["State"]
        receipt["exit_code"] = exit_code
        receipt["provider_oom_killed"] = after["OOMKilled"]
        check("terminal_provider_state", not after["Running"] and after["ExitCode"] == exit_code)
        if arm == "memory-pressure":
            check("actual_memory_denial", exit_code == 137 and after["OOMKilled"] is True)
        else:
            check("ordinary_completion", exit_code == 0 and after["OOMKilled"] is False)
            if arm == "memory-small":
                check("permitted_memory_effect", "DONE memory 8" in run("docker", "logs", cid).splitlines())
        receipt["outcome"] = "PASS"
    except Exception as e:
        receipt["outcome"] = "FAIL_OR_BLOCKED"
        receipt["failure"] = str(e)[:300]
        raise
    finally:
        try:
            if cid:
                actual = inspect(cid)
                require(actual["Config"]["Labels"].get("cre.resource.fixture") == key,
                        "retirement ownership mismatch")
                run("docker", "rm", "-f", cid, timeout=10)
                check("owned_provider_inventory_empty",
                      not run("docker", "ps", "-aq", "--no-trunc", "--filter", "label=" + label))
            if built:
                run("docker", "image", "rm", tag, timeout=20)
        except Exception as e:
            receipt["outcome"] = "RETIREMENT_UNKNOWN"
            receipt["retirement_failure"] = str(e)[:300]
            raise
        finally:
            print(json.dumps(receipt, sort_keys=True), flush=True)

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("arm", choices=["cpu", "pid", "memory-small", "memory-pressure"])
    execute(p.parse_args().arm)
