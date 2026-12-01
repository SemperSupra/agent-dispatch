#!/usr/bin/env python3
"""Fixed, source-known public MIPS recovery: live observation and bounded STOP qualification."""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile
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

def freeze_state(body):
    """Observe actual cgroup freezer state, not just provider acknowledgement."""
    require(sample(body["container"], body["owner"], body["image"]) == body,
            "freezer incarnation changed")
    state = identity(body["container"], body["owner"], body["image"])["State"]
    frozen = counters(Path(body["cgroup"])/"cgroup.events")["frozen"]
    require(frozen in (0, 1) and state["Pid"] == body["pid"], "invalid freezer observation")
    require(sample(body["container"], body["owner"], body["image"]) == body,
            "freezer incarnation changed during observation")
    return {"body": body, "frozen": frozen, "provider_paused": state["Paused"],
            "observed_monotonic_ns": time.monotonic_ns()}


def wait_frozen(body, expected):
    until = time.monotonic() + 4
    while time.monotonic() < until:
        result = freeze_state(body)
        if result["frozen"] == expected and result["provider_paused"] == bool(expected):
            return result
        time.sleep(.05)
    raise RuntimeError("freezer state not independently confirmed")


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
        elif action in ("pause", "thaw"):
            wanted = int(action == "pause")
            before = freeze_state(actual)
            require(before["frozen"] == 1-wanted and before["provider_paused"] == bool(1-wanted),
                    "unexpected initial freezer state")
            began = time.monotonic()
            run("docker", "pause" if wanted else "unpause", actual["container"], timeout=8)
            after = wait_frozen(actual, wanted)
            emit({"outcome": "PAUSE_ACK" if wanted else "THAW_ACK", "body": actual,
                  "observer_pid": os.getpid(), "elapsed_ms": round((time.monotonic()-began)*1000),
                  "before": before, "after": after})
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
            {"observe":"LIVE","stop":"STOP_ACK","pause":"PAUSE_ACK","thaw":"THAW_ACK"}[action]), "control verdict")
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


class ObservationMissing(RuntimeError):
    pass


def observe_denial(body, output, timeout_s=8):
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        require(sample(body["container"], body["owner"], body["image"]) == body,
                "body changed before denial observation")
        p = subprocess.run(["docker", "logs", body["container"]], check=True,
                           capture_output=True, text=True,
                           timeout=max(.1, min(4, deadline-time.monotonic())))
        require(not p.stdout.strip(), "unexpected guest stdout before input release")
        event = parse_denial(p.stderr)
        if event is not None:
            require(sample(body["container"], body["owner"], body["image"]) == body,
                    "body changed during denial observation")
            require(output.read_bytes() == b"\xff"*4, "output changed before release")
            return {**event, "body": body, "observed_monotonic_ns": time.monotonic_ns(),
                    "independent_scratch_hex": output.read_bytes().hex()}
        time.sleep(.1)
    raise ObservationMissing("protected open observation unavailable before deadline")


def observe_then_lose_follower(body, output):
    """Intentional loss of a real, owned docker-log follower, not guest failure."""
    require(sample(body["container"], body["owner"], body["image"]) == body,
            "body changed before follower")
    begin = time.monotonic()
    p = subprocess.Popen(["docker", "logs", "--follow", body["container"]],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    pending = b""
    event = None
    try:
        # A real observed trace line establishes the follower had connected.
        # It is deliberately NOT accepted as current gate evidence after loss.
        while time.monotonic() - begin < 8:
            require(p.poll() is None, "follower exited before injected loss")
            ready, _, _ = select.select([p.stdout, p.stderr], [], [], .2)
            for stream in ready:
                chunk = os.read(stream.fileno(), 4096)
                require(chunk, "follower stream closed before injected loss")
                require(stream is p.stderr, "unexpected stdout while FIFO gated")
                pending += chunk
                require(len(pending) <= 65536, "follower trace limit")
            if b"\n" in pending:
                complete = pending[:pending.rfind(b"\n")+1]
                event = parse_denial(complete.decode("utf-8", errors="strict"))
                if event:
                    break
        require(event is not None and p.poll() is None, "live follower not established")
        require(output.read_bytes() == b"\xff"*4, "scratch changed before observer loss")
        p.kill()
        rc = p.wait(timeout=5)
        require(rc == -9, "owned follower termination not observed")
        require(sample(body["container"], body["owner"], body["image"]) == body,
                "guest changed after observer loss")
        return {"outcome": "OBSERVER_LOST", "injected": True,
                "body": body, "observer_pid": p.pid, "observer_exit": rc,
                "prior_trace_not_current": event["trace_line"],
                "accepted_gate_observation": False,
                "elapsed_ms": round((time.monotonic()-begin)*1000),
                "independent_scratch_hex": output.read_bytes().hex()}
    finally:
        if p.poll() is None:
            p.kill()
            p.wait(timeout=5)
        p.stdout.close()
        p.stderr.close()


def observe_missing_trace(body, output):
    """Fixed missing-vantage experiment with an explicit 2-second deadline."""
    begin = time.monotonic()
    try:
        observe_denial(body, output, timeout_s=2)
    except ObservationMissing:
        require(sample(body["container"], body["owner"], body["image"]) == body,
                "guest changed after observation deadline")
        require(output.read_bytes() == b"\xff"*4, "scratch changed during deadline")
        elapsed = round((time.monotonic()-begin)*1000)
        require(1800 <= elapsed < 8000, "missing trace deadline outside fixture bound")
        return {"outcome": "OBSERVATION_DEADLINE", "injected": True,
                "body": body, "accepted_gate_observation": False,
                "deadline_ms": 2000, "elapsed_ms": elapsed,
                "independent_scratch_hex": output.read_bytes().hex()}
    raise RuntimeError("missing-trace fault unexpectedly produced accepted evidence")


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

def observe_disconnected_transport(body):
    """Fixed, private non-listening Unix socket; read-only client request only.

    The default provider is never changed or stopped. No daemon receives this
    deliberately disconnected lookup, and no mutating request is attempted.
    """
    with tempfile.TemporaryDirectory(prefix="cre-transport-") as directory:
        endpoint = Path(directory)/"socket"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(endpoint))
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(2)
            observed_errno = probe.connect_ex(str(endpoint))
        require(observed_errno == errno.ECONNREFUSED, "expected refused Unix connection not observed")
        p = subprocess.run(["docker", "--host", "unix://"+str(endpoint), "inspect",
                            "--type", "container", body["cid"]],
                           capture_output=True, text=True, timeout=5)
        require(p.returncode > 0 and p.stdout.strip() in ("", "[]"),
                "unexpected disconnected Docker lookup response")
        require("cannot connect" in p.stderr.lower() or "connection refused" in p.stderr.lower(),
                "Docker transport refusal not established")
        return {"socket_errno": observed_errno, "client_exit": p.returncode,
                "operation": "read_only_inspect", "mutation_issued": False,
                "endpoint": "isolated_non_listening_unix_socket"}


def cleanup_body(arm, body, image, inject_identity=False, inject_transport=False):
    """One bounded attempt on the exact created fixture, never a global sweep."""
    record = {"arm": arm, "container": body["cid"], "owner": body["owner"],
              "outcome": "UNKNOWN", "remove_ack": False}
    try:
        if inject_transport:
            evidence = observe_disconnected_transport(body)
            require(sample(body["cid"], body["owner"], image) == body["live"],
                    "body changed during disconnected transport")
            record["outcome"] = "TRANSPORT_REFUSED_INJECTED"
            record["reason"] = "disconnected read-only lookup"
            record["transport"] = evidence
            return record
        if inject_identity:
            # Exercise the actual provider identity reader with a wrong label,
            # on our own fixed body; no mutation follows the rejected lookup.
            wrong = body["owner"][:-len(arm)] + ("sibling" if arm == "owned" else "owned")
            try:
                identity(body["cid"], wrong, image)
            except RuntimeError as e:
                require(str(e) == "fixture ownership or image mismatch",
                        "unexpected injected identity result")
                require(sample(body["cid"], body["owner"], image) == body["live"],
                        "body changed during injected refusal")
                record["outcome"] = "REFUSED_INJECTED"
                record["reason"] = str(e)
                return record
            raise RuntimeError("injected identity unexpectedly accepted")
        info = identity(body["cid"], body["owner"], image)
        state = info["State"]
        if state["Running"] and "live" in body:
            require(sample(body["cid"], body["owner"], image) == body["live"],
                    "cleanup incarnation mismatch")
        if state["Paused"]:
            require("live" in body and sample(body["cid"], body["owner"], image) == body["live"],
                    "paused cleanup identity unknown")
            record["paused_before"] = True
            run("docker", "unpause", body["cid"], timeout=8)
            thawed = wait_frozen(body["live"], 0)
            require(thawed["body"] == body["live"], "cleanup thaw incarnation mismatch")
            record["thawed"] = True
        run("docker", "rm", "-f", body["cid"], timeout=15)
        record["remove_ack"] = True
        record["inventory_empty"] = not run("docker", "ps", "-aq", "--no-trunc",
                                          "--filter", "label="+LABEL+"="+body["owner"])
        require(record["inventory_empty"], "fixture container inventory not empty")
        require("live" in body, "no captured process/cgroup incarnation")
        deadline = time.monotonic() + 4
        while True:
            gone, scope = retired(body["live"])
            if gone or time.monotonic() >= deadline:
                break
            time.sleep(.05)
        record["process_cgroup_retired"] = gone
        record["cgroup_after"] = scope
        require(gone, "fixture process/cgroup retirement unconfirmed")
        record["scratch_hex"] = body["output"].read_bytes().hex()
        record["outcome"] = "CONFIRMED_ABSENT"
    except Exception as e:
        record["reason"] = type(e).__name__ + ": " + str(e)[:300]
    return record


def cleanup_fixture(bodies, image, tag, result):
    """Independent body attempts; image removal depends on proven body retirement."""
    attempts = []
    final = {}
    fault_kind = result.get("cleanup_fault", {}).get("kind")
    inject = fault_kind is not None
    for arm, body in bodies.items():
        rec = cleanup_body(arm, body, image,
                           inject_identity=fault_kind in ("identity", "identity-paused") and arm == "owned",
                           inject_transport=fault_kind == "transport" and arm == "owned")
        attempts.append(rec)
        final[arm] = rec
    # Retry only the deliberate, positively identified pre-mutation refusal.
    # An ambiguous provider mutation or an unexpected real error is not retried.
    pre_mutation_refusal = {"identity": "REFUSED_INJECTED",
                            "identity-paused": "REFUSED_INJECTED",
                            "transport": "TRANSPORT_REFUSED_INJECTED"}.get(fault_kind)
    if pre_mutation_refusal and final.get("owned", {}).get("outcome") == pre_mutation_refusal:
        rec = cleanup_body("owned", bodies["owned"], image)
        attempts.append(rec)
        final["owned"] = rec
    all_bodies = all(r["outcome"] == "CONFIRMED_ABSENT" for r in final.values())
    result["cleanup_observations"] = {"attempts": attempts, "image_tag": tag,
                                      "image": "UNKNOWN"}
    for arm, rec in final.items():
        result["checks"][arm+"_inventory_empty"] = rec["outcome"] == "CONFIRMED_ABSENT"
    if image and all_bodies:
        try:
            require(fixture.produce.inspect("image", tag)["Id"] == image,
                    "owned image identity changed")
            run("docker", "image", "rm", tag, timeout=20)
            require(not run("docker", "image", "ls", "-q", "--filter", "reference="+tag),
                    "fixture image tag still present")
            result["cleanup_observations"]["image"] = "TAG_CONFIRMED_ABSENT"
            result["checks"]["owned_image_tag_retired"] = True
        except Exception as e:
            result["cleanup_observations"]["image_reason"] = type(e).__name__ + ": " + str(e)[:300]
            result["checks"]["owned_image_tag_retired"] = False
    elif image:
        result["cleanup_observations"]["image_reason"] = "dependent body retirement unknown"
        result["checks"]["owned_image_tag_retired"] = False
    complete = (set(final) == {"owned", "sibling"} and all_bodies
                and result["cleanup_observations"]["image"] == "TAG_CONFIRMED_ABSENT")
    if result["outcome"] == "PASS" and complete:
        result["retirement"] = "FIXTURE_CONFIRMED_ABSENT"
    elif inject and complete and attempts[0]["outcome"] == pre_mutation_refusal:
        # The operation failed intentionally; only this fixture's retirement
        # can be confirmed. Never promote the failed operation to PASS.
        result["retirement"] = "FIXTURE_CONFIRMED_ABSENT"
    elif not all_bodies or (image and result["cleanup_observations"]["image"] != "TAG_CONFIRMED_ABSENT"):
        result["outcome"] = "RETIREMENT_UNKNOWN"
        result["retirement_failure"] = "at least one scoped cleanup observation unknown"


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
    fault = "missing-trace" if args.missing_trace else args.observer_fault
    require(not (args.freeze_resume or fault) or args.detect_denial,
            "additional mode requires --detect-denial")
    require(not args.cleanup_fault or not (args.detect_denial or args.freeze_resume or fault),
            "cleanup fault is a separate fixed experiment")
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
                      *(["-strace", "-cpu", "24KEc", "/opt/cre/recover-mips"]
                        if args.detect_denial and not (fault == "missing-trace" and arm == "owned") else []))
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
        if args.cleanup_fault:
            if args.cleanup_fault == "identity-paused":
                result["observations"]["cleanup_pause"] = call("pause", sibling)
                require(wait_frozen(sibling, 1)["body"] == sibling, "cleanup pause not confirmed")
            result["cleanup_fault"] = {"kind": args.cleanup_fault, "injected": True,
                                       "both_live_before_abort": True, "gate_released": False}
            raise RuntimeError("injected exercise abort before gate release")
        if args.detect_denial:
            if fault:
                fail_observer = (observe_then_lose_follower if fault == "follower-exit"
                                 else observe_missing_trace)
                result["observer_fault"] = fail_observer(own, bodies["owned"]["output"])
                check("owned_observation_unavailable_no_effect",
                      result["observer_fault"]["accepted_gate_observation"] is False
                      and result["observer_fault"]["independent_scratch_hex"] == "ffffffff"
                      and result["observer_fault"]["body"] == own)
                result["denial_observations"]["sibling"] = observe_denial(
                    sibling, bodies["sibling"]["output"])
                check("sibling_observation_available_owned_gate_closed",
                      set(result["denial_observations"]) == {"sibling"}
                      and bodies["owned"]["output"].read_bytes() == b"\xff"*4)
            else:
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
        if args.freeze_resume:
            # Freeze only the existing sibling that will subsequently complete recovery.
            foreign = dict(sibling, container=own["container"])
            stale_sibling = dict(sibling, start_ticks=sibling["start_ticks"]+1)
            result["observations"]["foreign_pause"] = call("pause", foreign, rc=2)
            result["observations"]["stale_pause"] = call("pause", stale_sibling, rc=2)
            before = wait_frozen(sibling, 0)
            check("freeze_foreign_stale_refused", before["frozen"] == 0
                  and wait_frozen(own, 0)["frozen"] == 0)
            result["observations"]["pause"] = call("pause", sibling)
            frozen = wait_frozen(sibling, 1)
            check("sibling_frozen_observed", frozen["frozen"] == 1 and frozen["provider_paused"]
                  and bodies["sibling"]["output"].read_bytes() == b"\xff"*4)
            result["observations"]["foreign_thaw"] = call("thaw", foreign, rc=2)
            result["observations"]["stale_thaw"] = call("thaw", stale_sibling, rc=2)
            still = wait_frozen(sibling, 1)
            check("thaw_foreign_stale_refused", still["frozen"] == 1)
            check("owned_unchanged_during_freeze", wait_frozen(own, 0)["body"] == own
                  and bodies["owned"]["output"].read_bytes() == b"\xff"*4)
            result["observations"]["thaw"] = call("thaw", sibling)
            resumed = wait_frozen(sibling, 0)
            result["freeze_observations"] = {"before": before, "frozen": frozen,
                                              "still_frozen": still, "resumed": resumed}
            check("sibling_thawed_same_incarnation", resumed["body"] == sibling
                  and not resumed["provider_paused"] and resumed["frozen"] == 0
                  and bodies["sibling"]["output"].read_bytes() == b"\xff"*4)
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
        try:
            # No fixture data is released in cleanup. Keep remaining gate
            # descriptors open during all independent retirement attempts.
            cleanup_fixture(bodies, image, tag, result)
        except Exception as e:
            result["retirement_failure"] = type(e).__name__ + ": " + str(e)[:300]
            result["outcome"] = "RETIREMENT_UNKNOWN"
            result["retirement"] = "UNKNOWN"
        finally:
            for arm, fd in fds.items():
                try:
                    os.close(fd)
                except OSError as e:
                    result.setdefault("gate_close_failures", {})[arm] = type(e).__name__
                    result["retirement"] = "UNKNOWN"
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
    x.add_argument("--freeze-resume", action="store_true",
                   help="verify same-incarnation sibling cgroup freeze/thaw before recovery")
    extra = x.add_mutually_exclusive_group()
    extra.add_argument("--missing-trace", action="store_true",
                       help="alias for --observer-fault missing-trace")
    extra.add_argument("--observer-fault", choices=("follower-exit", "missing-trace"),
                       help="fixed detector qualification fault, never an arbitrary target")
    x.add_argument("--cleanup-fault", choices=("identity", "identity-paused", "transport"),
                   help="fixed pre-release abort and deliberate identity or disconnected read-only lookup refusal")
    x.add_argument("--checkout", required=True)
    x.add_argument("--run-id", required=True)
    x.add_argument("--run-attempt", required=True)
    x.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    if a.command == "describe":
        emit({"schema": SCHEMA, "scope": SCOPE, "commands": ["describe","exercise"],
              "effects": "build fixed original guest; two bounded containers; observe, stop owned, release sibling, retire",
              "optional_detector": "--detect-denial (fixed guest QEMU trace; no host kernel audit)",
              "optional_modes": ["--detect-denial --freeze-resume", "--detect-denial --missing-trace",
                                 "--detect-denial --observer-fault follower-exit"],
              "composable": "one fixed observer fault may be combined with sibling freeze/resume",
              "cleanup_fault_modes": ["identity", "identity-paused", "transport"],
              "unsupported": ["arbitrary target", "host-wide containment", "remote control", "checkpoint restore", "private CRE"]})
        return 0
    try:
        return exercise(a)
    except (operate.Refused, OSError, RuntimeError, subprocess.SubprocessError) as e:
        emit({"schema": SCHEMA, "outcome": "BLOCKED", "reason": str(e)[:300]})
        return 2

if __name__ == "__main__":
    sys.exit(main())
