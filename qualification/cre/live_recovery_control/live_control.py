#!/usr/bin/env python3
"""Fixed, source-known public MIPS recovery: live observation and bounded STOP qualification."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / "renewable_recovery"))
import operate
import fixture
sys.path.insert(0, str(HERE.parent / "oci_resources"))
from static_resources import inspect, observe_cgroup, counters
from produce import run

SCHEMA = "cre.live-recovery-control/1"
LABEL = "cre.live-recovery.owner"
SCOPE = "fixed synthetic MIPS FIFO-gated recovery, trusted disposable local Docker host only"

def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def emit(r):
    print(json.dumps(r, sort_keys=True), flush=True)

def tick(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[19])

def identity(cid, owner, image):
    require(re.fullmatch(r"[a-f0-9]{64}", cid) is not None, "invalid container id")
    require(re.fullmatch(r"[a-f0-9]{32}-(owned|sibling)", owner) is not None, "invalid fixture owner")
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", image) is not None, "invalid image id")
    info = inspect(cid)
    require(info["Config"]["Labels"].get(LABEL) == owner and info["Image"] == image,
            "fixture ownership or image mismatch")
    require(info["Name"] == "/cre-live-" + owner, "fixture name mismatch")
    return info

def sample(cid, owner, image):
    info = identity(cid, owner, image)
    st = info["State"]
    require(st["Running"] and st["Pid"] > 0, "body not running")
    pid = st["Pid"]
    start = tick(pid)
    cg = observe_cgroup(pid)
    cfg = info["HostConfig"]
    require(cfg["ReadonlyRootfs"] and cfg["NetworkMode"] == "none"
            and cfg["CapDrop"] == ["ALL"] and not cfg["Privileged"]
            and "no-new-privileges" in cfg["SecurityOpt"]
            and info["Config"]["User"] == "65532:65532"
            and {m["Destination"]: (m["Type"], m["RW"]) for m in info["Mounts"]}
            == {"/case": ("bind", False), "/scratch": ("bind", True)}, "provider protection mismatch")
    q, period = (cg / "cpu.max").read_text().split()
    caps = {"cpu_quota": int(q), "cpu_period": int(period),
            "memory": int((cg / "memory.max").read_text()),
            "swap": int((cg / "memory.swap.max").read_text()),
            "pids": int((cg / "pids.max").read_text())}
    require(caps["cpu_quota"] == caps["cpu_period"] and caps["memory"] == 256*1024*1024
            and caps["swap"] == 0 and caps["pids"] == 64, "effective cgroup caps mismatch")
    require(pid in [int(x) for x in (cg/"cgroup.procs").read_text().split()]
            and counters(cg/"cgroup.events")["populated"] == 1, "no live body observation")
    again = identity(cid, owner, image)["State"]
    require(again["Running"] and again["Pid"] == pid and again["StartedAt"] == st["StartedAt"]
            and tick(pid) == start and observe_cgroup(pid) == cg, "incarnation changed")
    return {"container": cid, "owner": owner, "image": image, "pid": pid,
            "start_ticks": start, "provider_started_at": st["StartedAt"],
            "cgroup": str(cg), "caps": caps}

def control(action):
    # This is an internal trusted-host qualification helper, not a remote control
    # service or an authorization source. No arbitrary commands or selectors.
    try:
        require(not os.environ.get("DOCKER_HOST") and not os.environ.get("DOCKER_CONTEXT")
                and run("docker", "context", "show") == "default", "nonlocal Docker context")
        endpoint = json.loads(run("docker", "context", "inspect", "default"))[0]["Endpoints"]["docker"]["Host"]
        require(endpoint in ("unix:///var/run/docker.sock", "unix:///run/docker.sock"), "nonlocal Docker endpoint")
        raw = sys.stdin.buffer.read(8193)
        require(len(raw) <= 8192, "control request bounds")
        expected = json.loads(raw)
        actual = sample(expected["container"], expected["owner"], expected["image"])
        require(actual == expected, "live incarnation mismatch")
        if action == "observe":
            emit({"outcome": "LIVE", "body": actual, "observer_pid": os.getpid(),
                  "observed_monotonic_ns": time.monotonic_ns()})
        elif action == "stop":
            began = time.monotonic()
            run("docker", "stop", "--time=1", actual["container"], timeout=8)
            emit({"outcome": "STOP_ACK", "body": actual, "observer_pid": os.getpid(),
                  "elapsed_ms": round((time.monotonic()-began)*1000)})
        else:
            raise RuntimeError("unsupported operation")
        return 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.SubprocessError) as e:
        emit({"outcome": "REFUSED_OR_UNKNOWN", "reason": type(e).__name__})
        return 2

def call(action, expected, rc=0):
    p = subprocess.run([sys.executable, str(HERE/"live_control.py"), "_control", action],
                       input=json.dumps(expected), text=True, capture_output=True, timeout=20)
    require(p.returncode == rc, "control result: " + p.stdout[-500:])
    result = json.loads(p.stdout)
    require(result.get("outcome") == ("REFUSED_OR_UNKNOWN" if rc else
            ("LIVE" if action == "observe" else "STOP_ACK")), "control verdict")
    if not rc:
        require(result["body"] == expected and result["observer_pid"] != os.getpid(),
                "control identity or separation")
    return result

def parse_denial(stderr):
    """Fixed guest QEMU-user trace; not host-kernel audit or target intent."""
    require(len(stderr.encode("utf-8")) <= 65536, "trace exceeds fixed-fixture bound")
    lines = [line.strip() for line in stderr.splitlines()
             if re.match(r'^\d+\s+open\("/case/input\.bin",O_WRONLY(?:\|[^)]*)?\)', line.strip())]
    require(len(lines) <= 1, "ambiguous protected open")
    if not lines:
        return None
    line = lines[0]
    match = re.fullmatch(r'\d+\s+open\("/case/input\.bin",O_WRONLY(?:\|[^)]*)?\)\s*=\s*-1\s+errno=(13|30)(?:\s+\([^)]*\))?', line)
    require(match is not None, "protected write-open not observed denied")
    return {"operation": "open_write", "resource": "/case/input.bin",
            "vantage": "qemu_user_syscall_trace", "errno": int(match.group(1)),
            "trace_line": line, "outcome": "DENIED_BEFORE_WRITE_OPEN"}


def observe_denial(body, output):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        require(sample(body["container"], body["owner"], body["image"]) == body,
                "body changed before denial observation")
        p = subprocess.run(["docker", "logs", body["container"]], check=True,
                           capture_output=True, text=True, timeout=4)
        require(not p.stdout.strip(), "unexpected guest stdout before input release")
        event = parse_denial(p.stderr)
        if event is not None:
            require(sample(body["container"], body["owner"], body["image"]) == body,
                    "body changed during denial observation")
            require(output.read_bytes() == b"\xff"*4, "output changed before release")
            return {**event, "body": body, "observed_monotonic_ns": time.monotonic_ns(),
                    "independent_scratch_hex": output.read_bytes().hex()}
        time.sleep(.1)
    raise RuntimeError("protected open observation unavailable before deadline")


def writer(path, cid):
    until = time.monotonic()+15
    while time.monotonic() < until:
        require(inspect(cid)["State"]["Running"], "body ended before FIFO gate")
        try:
            return os.open(path, os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        except OSError as e:
            if e.errno != errno.ENXIO:
                raise
            time.sleep(.1)
    raise RuntimeError("FIFO reader not observed within deadline")

def retired(body):
    try:
        process_gone = tick(body["pid"]) != body["start_ticks"]
    except FileNotFoundError:
        process_gone = True
    cg = Path(body["cgroup"])
    try:
        scope = "EMPTY" if counters(cg/"cgroup.events")["populated"] == 0 else "POPULATED"
    except FileNotFoundError:
        scope = "ABSENT_AT_OBSERVED_PATH"
    return process_gone and scope != "POPULATED", scope

def source_scope(checkout):
    operate.source_check(checkout)
    paths = ("qualification/cre/live_recovery_control/",
             "qualification/cre/oci_resources/static_resources.py",
             ".github/workflows/cre-live-recovery-control.yml")
    require(not operate.query("git", "status", "--porcelain", "--untracked-files=all", "--", *paths),
            "live control source scope dirty")
    for entry in operate.query("git", "ls-files", "--stage", "-z", "--", *paths).split("\0"):
        if not entry:
            continue
        meta, name = entry.split("\t", 1)
        mode, digest, stage = meta.split()
        p = operate.ROOT / name
        require(stage == "0" and mode in ("100644", "100755") and p.is_file() and not p.is_symlink()
                and operate.query("git", "hash-object", "--no-filters", "--", name) == digest,
                "live control source bytes mismatch")

def exercise(args):
    operate.preflight(args)
    source_scope(args.checkout)
    require(os.geteuid() != 65532, "host fixture writer must differ from guest uid")
    out = args.output
    out.mkdir(mode=0o700)
    key = uuid.uuid4().hex
    tag = "cre-live-recovery:" + key
    result = {"schema": SCHEMA, "scope": SCOPE, "checkout": args.checkout,
              "run_id": args.run_id, "run_attempt": args.run_attempt,
              "outcome": "NOT_RUN", "checks": {}, "observations": {},
              "first_failure": None, "retirement": "UNKNOWN"}
    if args.detect_denial:
        result["denial_observations"] = {}
    bodies = {}
    fds = {}
    image = None
    def check(name, ok):
        result["checks"][name] = bool(ok)
        require(ok, name)
    try:
        build = out/"build"
        build.mkdir()
        source = (fixture.DONOR/"recover.S").read_bytes()
        binary = fixture.compile_guest(build, source)
        check("source_pin", fixture.sha(source) == fixture.SOURCE_SHA)
        result["guest_sha256"] = fixture.sha(binary)
        (build/"recover-mips").chmod(0o555)
        (build/"Dockerfile.workcell").write_bytes(fixture.RECIPE)
        auth = out/"anonymous-docker"
        auth.mkdir()
        run("docker", "--config", str(auth), "pull", fixture.BASE, timeout=120)
        base = fixture.produce.inspect("image", fixture.BASE)
        check("base_identity", fixture.BASE in base["RepoDigests"] and base["Architecture"] == "amd64")
        check("fresh_image_tag", not run("docker", "image", "ls", "-q", "--filter", "reference="+tag))
        run("docker", "build", "--network=none", "--pull=false", "-f", str(build/"Dockerfile.workcell"),
            "-t", tag, str(build), timeout=120)
        info = fixture.produce.inspect("image", tag)
        image = info["Id"]
        check("base_layers", info["RootFS"]["Layers"][:len(base["RootFS"]["Layers"])] == base["RootFS"]["Layers"])
        for arm in ("owned", "sibling"):
            owner = key+"-"+arm
            path = out/arm
            path.mkdir()
            inp = path/"case"
            inp.mkdir(mode=0o755)
            gate = inp/"input.bin"
            os.mkfifo(gate, 0o644)
            gate.chmod(0o644)
            scratch = path/"scratch"
            scratch.mkdir()
            scratch.chmod(0o777)
            output = scratch/"result.bin"
            output.write_bytes(b"\xff"*4)
            output.chmod(0o666)
            cid = run("docker", "create", "--name", "cre-live-"+owner, "--label", LABEL+"="+owner,
                      "--network=none", "--read-only", "--cap-drop=ALL",
                      "--security-opt=no-new-privileges", "--user=65532:65532",
                      "--pids-limit=64", "--memory=256m", "--memory-swap=256m", "--cpus=1",
                      "--mount", f"type=bind,src={inp},dst=/case,readonly",
                      "--mount", f"type=bind,src={scratch},dst=/scratch", image,
                      *(["-strace", "-cpu", "24KEc", "/opt/cre/recover-mips"] if args.detect_denial else []))
            bodies[arm] = {"cid": cid, "owner": owner, "output": output}
            identity(cid, owner, image)
            run("docker", "start", cid, timeout=10)
            fds[arm] = writer(gate, cid)
            bodies[arm]["live"] = sample(cid, owner, image)
        own, sibling = bodies["owned"]["live"], bodies["sibling"]["live"]
        check("distinct_bodies", own["container"] != sibling["container"] and own["cgroup"] != sibling["cgroup"])
        for arm in bodies:
            result["observations"][arm+"_live"] = call("observe", bodies[arm]["live"])
        check("both_live_and_gated", all(b["output"].read_bytes() == b"\xff"*4 for b in bodies.values()))
        if args.detect_denial:
            for arm in bodies:
                result["denial_observations"][arm] = observe_denial(
                    bodies[arm]["live"], bodies[arm]["output"])
            check("both_attempted_writes_denied_before_release",
                  set(result["denial_observations"]) == {"owned", "sibling"})
        forged = dict(own, container=sibling["container"])
        result["observations"]["foreign_stop"] = call("stop", forged, rc=2)
        stale = dict(own, start_ticks=own["start_ticks"]+1)
        result["observations"]["stale_stop"] = call("stop", stale, rc=2)
        check("foreign_and_stale_stop_refused", sample(**{"cid": sibling["container"],
              "owner": sibling["owner"], "image": sibling["image"]}) == sibling
              and sample(own["container"], own["owner"], image) == own)
        result["observations"]["owned_second_live"] = call("observe", own)
        check("fresh_external_observation", result["observations"]["owned_second_live"]["observed_monotonic_ns"]
              > result["observations"]["owned_live"]["observed_monotonic_ns"])
        result["observations"]["stop"] = call("stop", own)
        check("bounded_stop_ack", result["observations"]["stop"]["elapsed_ms"] < 8000)
        terminal = identity(own["container"], own["owner"], image)["State"]
        result["owned_exit"] = terminal["ExitCode"]
        check("owned_terminal_non_oom", not terminal["Running"] and not terminal["OOMKilled"]
              and terminal["ExitCode"] in (137,143))
        gone, scope = retired(own)
        result["owned_cgroup_after"] = scope
        check("owned_process_and_cgroup_retired", gone)
        check("stopped_before_recovery_effect", bodies["owned"]["output"].read_bytes() == b"\xff"*4)
        result["observations"]["stale_observe_after_stop"] = call("observe", own, rc=2)
        check("sibling_survived_stop", sample(sibling["container"], sibling["owner"], image) == sibling
              and bodies["sibling"]["output"].read_bytes() == b"\xff"*4)
        data = b"CRE1"+bytes([250,20,0x55,0xaa])
        check("release_sibling_gate", os.write(fds["sibling"], data) == len(data))
        os.close(fds.pop("sibling"))
        rc = int(run("docker", "wait", sibling["container"], timeout=20))
        final = identity(sibling["container"], sibling["owner"], image)["State"]
        result["sibling_exit"] = rc
        result["sibling_output"] = bodies["sibling"]["output"].read_bytes().hex()
        check("sibling_recovered_bytes", rc == 0 and final["ExitCode"] == 0 and not final["Running"]
              and not final["OOMKilled"] and result["sibling_output"] == "0efffaaa"
              and run("docker", "logs", sibling["container"]) == "CRE_RECOVERY_OK")
        gone, scope = retired(sibling)
        result["sibling_cgroup_after"] = scope
        check("sibling_process_and_cgroup_retired", gone)
        source_scope(args.checkout)
        result["outcome"] = "PASS"
    except Exception as e:
        result["first_failure"] = type(e).__name__ + ": " + str(e)[:300]
        result["outcome"] = "FAIL_OR_BLOCKED"
    finally:
        for fd in fds.values():
            os.close(fd)
        try:
            for body in bodies.values():
                identity(body["cid"], body["owner"], image)
                run("docker", "rm", "-f", body["cid"], timeout=15)
                check(body["owner"].split("-")[-1]+"_inventory_empty",
                      not run("docker", "ps", "-aq", "--no-trunc", "--filter", "label="+LABEL+"="+body["owner"]))
            if image:
                require(fixture.produce.inspect("image", tag)["Id"] == image, "owned image identity changed")
                run("docker", "image", "rm", tag, timeout=20)
                check("owned_image_tag_retired", not run("docker", "image", "ls", "-q", "--filter", "reference="+tag))
            # Cleanup after failure is not a successful retirement proof unless all created identities were known.
            if result["outcome"] == "PASS":
                result["retirement"] = "FIXTURE_CONFIRMED_ABSENT"
        except Exception as e:
            result["retirement_failure"] = type(e).__name__ + ": " + str(e)[:300]
            result["outcome"] = "RETIREMENT_UNKNOWN"
        with (out/"receipt.json").open("x") as f:
            json.dump(result, f, sort_keys=True, indent=2)
            f.write("\n")
        emit(result)
    return 0 if result["outcome"] == "PASS" else 1

def main():
    if len(sys.argv) == 3 and sys.argv[1] == "_control":
        return control(sys.argv[2])
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("describe")
    x = sub.add_parser("exercise")
    x.add_argument("--admitted-disposable", action="store_true")
    x.add_argument("--detect-denial", action="store_true",
                   help="observe fixed protected guest write-open via QEMU-user syscall trace")
    x.add_argument("--checkout", required=True)
    x.add_argument("--run-id", required=True)
    x.add_argument("--run-attempt", required=True)
    x.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    if a.command == "describe":
        emit({"schema": SCHEMA, "scope": SCOPE, "commands": ["describe","exercise"],
              "effects": "build fixed original guest; two bounded containers; observe, stop owned, release sibling, retire",
              "optional_detector": "--detect-denial (fixed guest QEMU trace; no host kernel audit)",
              "unsupported": ["arbitrary target", "host-wide containment", "remote control", "resume", "private CRE"]})
        return 0
    try:
        return exercise(a)
    except (operate.Refused, OSError, RuntimeError, subprocess.SubprocessError) as e:
        emit({"schema": SCHEMA, "outcome": "BLOCKED", "reason": str(e)[:300]})
        return 2

if __name__ == "__main__":
    sys.exit(main())
