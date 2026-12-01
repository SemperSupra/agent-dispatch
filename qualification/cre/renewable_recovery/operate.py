#!/usr/bin/env python3
"""Operate one fixed public synthetic recovery fixture on an admitted disposable venue."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
REL = "qualification/cre/renewable_recovery/"
SCHEMA = "cre.renewable-workcell-lifecycle/1"
STAGES = ("build", "vet", "native_recovery", "independent_audit", "offline_critic")
SCOPE = "fixed public synthetic MIPS recovery; not general sandbox or private CRE"
TOOLS = ("git", "go", "docker", "mips-linux-gnu-as", "mips-linux-gnu-ld",
         "mips-linux-gnu-readelf")


class Refused(Exception):
    pass


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def emit(value):
    print(json.dumps(value, sort_keys=True), flush=True)


def query(*command):
    try:
        return subprocess.check_output(command, cwd=ROOT, timeout=15, text=True,
                                       env={**os.environ, "GOTOOLCHAIN": "local", "GOPROXY": "off",
                                            "GOSUMDB": "off", "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"},
                                       stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise Refused("prerequisite_query_failed:" + command[0]) from exc


def source_check(checkout):
    need(query("git", "rev-parse", "HEAD") == checkout, "checkout_mismatch")
    scope = (REL, "qualification/cre/protected_recovery/",
             "qualification/cre/primitive_smoke/sealed/", ".github/workflows/cre-renewable-recovery.yml")
    need(not query("git", "status", "--porcelain", "--untracked-files=all", "--", *scope),
         "source_scope_dirty")
    # Git clean alone does not establish exact bytes when checkout filters apply.
    entries = query("git", "ls-files", "--stage", "-z", "--", *scope).split("\0")
    need(len(entries) > 1, "source_scope_empty")
    for entry in entries:
        if not entry:
            continue
        meta, name = entry.split("\t", 1)
        mode, digest, stage = meta.split()
        p = ROOT / name
        need(stage == "0" and mode in ("100644", "100755") and p.is_file() and not p.is_symlink(),
             "source_entry_not_regular")
        need(query("git", "hash-object", "--no-filters", "--", name) == digest, "source_byte_mismatch")


def preflight(args):
    need(args.admitted_disposable, "disposable_venue_acknowledgement_required")
    need(re.fullmatch(r"[0-9a-f]{40}", args.checkout) is not None, "invalid_checkout")
    for value in (args.run_id, args.run_attempt):
        need(re.fullmatch(r"[1-9][0-9]{0,19}", value) is not None, "invalid_run_identity")
    need(platform.system() == "Linux" and platform.machine() == "x86_64", "unsupported_host")
    need(all(shutil.which(x) for x in TOOLS), "missing_tool")
    out = args.output
    need(out.is_absolute() and out == out.resolve() and out.parent.is_dir()
         and not out.is_relative_to(ROOT) and not any(c in str(out) for c in ",\r\n"),
         "fresh_absolute_output_outside_checkout_required")
    need(not out.exists() and not out.is_symlink(), "output_already_exists")
    source_check(args.checkout)
    need(not os.environ.get("DOCKER_HOST") and not os.environ.get("DOCKER_CONTEXT"),
         "docker_endpoint_override_refused")
    need(query("docker", "context", "show") == "default", "nondefault_docker_context_refused")
    try:
        endpoint = json.loads(query("docker", "context", "inspect", "default"))[0]["Endpoints"]["docker"]["Host"]
    except (ValueError, KeyError, TypeError, IndexError) as exc:
        raise Refused("docker_endpoint_unknown") from exc
    need(endpoint in ("unix:///var/run/docker.sock", "unix:///run/docker.sock"),
         "nonlocal_or_unknown_docker_endpoint")
    need(bool(query("docker", "version", "--format", "{{.Server.Version}}")),
         "docker_server_unavailable")
    need(query("go", "env", "GOOS", "GOARCH").splitlines() == ["linux", "amd64"],
         "go_target_mismatch")
    return {"schema": SCHEMA, "outcome": "READY", "checkout": args.checkout,
            "run_id": args.run_id, "run_attempt": args.run_attempt, "scope": SCOPE,
            "authority": "caller must separately hold venue and fixture admission"}


def snapshot(out, state):
    tmp = out / ".lifecycle.next"
    with tmp.open("x", encoding="utf-8") as file:
        json.dump(state, file, sort_keys=True, indent=2)
        file.write("\n")
    os.replace(tmp, out / "lifecycle.json")


def run_stage(command, output, env, timeout):
    with output.open("xb") as log:
        proc = subprocess.Popen(command, cwd=ROOT, env=env, stdout=log,
                                stderr=subprocess.STDOUT, start_new_session=True)
        try:
            rc = proc.wait(timeout=timeout)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            # Owned process group only. Process exit is not provider retirement.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=10)
            raise
    with output.open("rb") as log:
        log.seek(max(0, output.stat().st_size - 32768))
        print(log.read().decode("utf-8", errors="replace"), end="", flush=True)
    return rc


def run(args):
    ready = preflight(args)
    out = args.output
    try:
        out.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise Refused("output_already_exists") from exc
    state = {**ready, "outcome": "RUNNING", "stage": "preflight",
             "completed": [], "retirement": "UNKNOWN",
             "liveness": "not established by this receipt", "first_failure": None}
    snapshot(out, state)
    env = {**os.environ, "RUNNER_TEMP": str(out), "GOTOOLCHAIN": "local",
           "GOPROXY": "off", "GOSUMDB": "off", "LC_ALL": "C",
           "PYTHONDONTWRITEBYTECODE": "1", "CRE_EXPECTED_CHECKOUT": args.checkout,
           "CRE_RUN_ID": args.run_id, "CRE_RUN_ATTEMPT": args.run_attempt}
    py = sys.executable
    commands = [
        ([py, REL + "fixture.py", "build"], "cre-renewable-build.log", 120),
        (["go", "-C", REL, "vet", "./..."], "cre-workcell-vet.log", 180),
        (["go", "-C", REL, "run", "-race", "."], "cre-renewable-native.log", 540),
        ([py, REL + "audit.py"], "cre-workcell-audit.log", 60),
        ([py, REL + "verify_evidence.py", "self-test", "--directory", str(out),
          "--run-id", args.run_id, "--run-attempt", args.run_attempt,
          "--checkout", args.checkout], "cre-workcell-critic.log", 60),
    ]
    try:
        for stage, (command, name, timeout) in zip(STAGES, commands):
            state["stage"] = stage
            snapshot(out, state)
            started = time.monotonic()
            rc = run_stage(command, out / name, env, timeout)
            if rc:
                state["first_failure"] = {"stage": stage, "exit_code": rc}
                raise RuntimeError("stage_exit")
            state["completed"].append({"stage": stage, "exit_code": rc,
                                       "elapsed_ms": round((time.monotonic() - started) * 1000)})
            if stage == "independent_audit":
                state["retirement"] = "FIXTURE_CONFIRMED_ABSENT"
            snapshot(out, state)
        state["stage"] = "source_readback"
        source_check(args.checkout)
        state["stage"] = "complete"
        state["outcome"] = "PASS"
    except (OSError, RuntimeError, Refused, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        state["outcome"] = "FAIL"
        if state["first_failure"] is None:
            state["first_failure"] = {"stage": state["stage"], "type": type(exc).__name__}
    snapshot(out, state)
    emit(state)
    return 0 if state["outcome"] == "PASS" else 1


def status(args):
    try:
        with (args.output / "lifecycle.json").open("rb") as file:
            data = file.read(32769)
        need(len(data) <= 32768, "status_size")
        receipt = json.loads(data)
        need(type(receipt) is dict and receipt.get("schema") == SCHEMA, "status_schema")
        emit({"schema": SCHEMA, "outcome": "RECORDED",
              "scope": "unverified stored status; no live observation", "record": receipt})
    except (OSError, ValueError, Refused) as exc:
        emit({"schema": SCHEMA, "outcome": "UNKNOWN", "reason": type(exc).__name__})
        return 2
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("describe", help="machine-readable capability and admission contract")
    for name in ("preflight", "run"):
        cmd = sub.add_parser(name)
        cmd.add_argument("--admitted-disposable", action="store_true")
        cmd.add_argument("--checkout", required=True)
        cmd.add_argument("--run-id", required=True)
        cmd.add_argument("--run-attempt", required=True)
        cmd.add_argument("--output", type=Path, required=True)
    sub.add_parser("status", help="read retained status, not live liveness").add_argument(
        "--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "describe":
        emit({"schema": SCHEMA, "capability": "fixed renewable recovery workcell",
              "commands": ["describe", "preflight", "run", "status"],
              "stages": list(STAGES), "tools": list(TOOLS),
              "requires": ["admitted disposable Linux AMD64", "local Docker",
                           "exact clean checkout", "fresh absolute output", "caller run identity"],
              "effects": "run builds source fixture, pulls pinned public base, runs bounded containers",
              "unsupported": ["arbitrary targets", "live STOP", "resume", "remote Docker",
                              "private CRE", "general containment"],
              "exit_codes": {"0": "command success", "1": "execution failed",
                             "2": "refused, unknown status, or invalid CLI syntax"}, "scope": SCOPE})
        return 0
    if args.command == "status":
        return status(args)
    try:
        if args.command == "preflight":
            emit(preflight(args))
            return 0
        return run(args)
    except Refused as exc:
        emit({"schema": SCHEMA, "outcome": "BLOCKED", "reason": str(exc)})
        return 2


if __name__ == "__main__":
    sys.exit(main())
