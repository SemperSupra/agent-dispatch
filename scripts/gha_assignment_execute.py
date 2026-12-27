#!/usr/bin/env python3
"""Use reviewed CPU profiles with one dynamic public-synthetic DLE envelope.

No scheduler, network call, credential, arbitrary code, dynamic workflow or
runner input. Caller/native replay admission remains a Sidecar responsibility.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

import gha_assignment_contract as contract
import gha_workload_request as profile

RECEIPT_V2 = "gha-workload-receipt/v2"


def plan(raw: str, source_sha: str) -> dict:
    return contract.admit(raw, trusted_source_sha=source_sha)


BROWSER_PROFILE = "browserparity-chromium-fixture-v1"


def browser_evidence_path(evidence_root: Path | None = None) -> Path:
    """Use a private working directory supplied by the isolated launcher."""
    import stat

    if evidence_root is None:
        return profile.ROOT / "browser-evidence"
    if not isinstance(evidence_root, Path) or not evidence_root.is_absolute():
        raise contract.Denied("BROWSER_EVIDENCE_ROOT_DENIED")
    try:
        info = evidence_root.lstat()
        if (evidence_root.resolve(strict=True) != evidence_root or not stat.S_ISDIR(info.st_mode)
                or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700):
            raise contract.Denied("BROWSER_EVIDENCE_ROOT_DENIED")
    except (OSError, RuntimeError) as exc:
        raise contract.Denied("BROWSER_EVIDENCE_ROOT_DENIED") from exc
    return evidence_root / "browser-evidence"


def browser_launch_plan(p: dict, env, *, evidence_root: Path | None = None) -> dict:
    """Fixed launcher inputs; worker metadata is not external admission proof."""
    if (p["profile_id"] != BROWSER_PROFILE or
            p["profile_path"] != "requests/gha/browserparity-chromium-fixture-v1.json" or
            p["workload"] != "browserparity-chromium-fixture" or
            p["runner"] != "ubuntu-24.04" or p["timeout_seconds"] != 240):
        raise contract.Denied("BROWSER_FIXED_LAUNCH_PROFILE_DENIED")
    source = p["source_sha"]
    assignment_digest = p["assignment_sha256"]
    run_id = env.get("GITHUB_RUN_ID", "")
    if (not re.fullmatch(r"[0-9a-f]{40}", source) or
            source != env.get("GITHUB_SHA") or
            not re.fullmatch(r"[0-9a-f]{64}", assignment_digest) or
            not re.fullmatch(r"[1-9][0-9]{0,19}", run_id) or
            env.get("GITHUB_RUN_ATTEMPT") != "1"):
        raise contract.Denied("BROWSER_NATIVE_IDENTITY_DENIED")
    if (env.get("RUNNER_ARCH") != "X64" or profile.platform.system() != "Linux" or
            profile.platform.machine() != "x86_64"):
        raise contract.Denied("BROWSER_RUNNER_SHAPE_DENIED")
    scope = hashlib.sha256("\0".join(("browserparity-run-scope/v1", source,
        assignment_digest, run_id, "1")).encode("ascii")).hexdigest()[:32]
    evidence = browser_evidence_path(evidence_root)
    return {"scope": scope, "evidence": evidence, "timeout_seconds": 240,
            "argv": [sys.executable, "-B", str(profile.ROOT / "scripts" / "paired_fixture.py"),
                     "--browser", "--run-scope", scope, "--raw-dir", str(evidence / "raw")]}


def browser_capture_process(launch: dict, *, cwd: Path, env: dict) -> dict:
    """Inactive review seam: fixed caller plan, isolated owned fixture only.

    Capture bounded output and preserve first failure. Never grants execution.
    Caller must provide separately qualified environment and process isolation.
    """
    import selectors
    import signal
    import subprocess
    import time
    import verify_browserparity_stream as stream
    import verify_browserparity_archive as archive

    evidence = launch["evidence"]
    evidence.mkdir(mode=0o700, exist_ok=False)
    limits = {"stream.jsonl": stream.MAX_STREAM, "stderr.txt": archive.MAX_STDERR}
    failure = None
    proc = None
    rc = None
    with (evidence / "stream.jsonl").open("xb") as out, (evidence / "stderr.txt").open("xb") as err:
        deadline = time.monotonic() + launch["timeout_seconds"]
        try:
            proc = subprocess.Popen(launch["argv"], cwd=cwd, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                start_new_session=True)
            with selectors.DefaultSelector() as sel:
                for pipe, dest in ((proc.stdout, out), (proc.stderr, err)):
                    sel.register(pipe, selectors.EVENT_READ, dest)
                while sel.get_map() and failure is None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        failure = "FAIL_TIMEOUT"
                        break
                    for key, _ in sel.select(remaining):
                        data = os.read(key.fd, 65536)
                        if not data:
                            sel.unregister(key.fileobj)
                            continue
                        dest = key.data
                        available = limits[Path(dest.name).name] - dest.tell()
                        dest.write(data[:available])
                        if len(data) > available:
                            failure = "FAIL_OUTPUT_LIMIT"
                            break
                if failure is None:
                    # Observe exit without reaping the leader: its PID remains reserved
                    # until process-group cleanup, avoiding a stale PGID signal.
                    while True:
                        status = os.waitid(os.P_PID, proc.pid,
                            os.WEXITED | os.WNOHANG | os.WNOWAIT)
                        if status is not None:
                            if status.si_code != os.CLD_EXITED or status.si_status != 0:
                                failure = "FAIL_CHILD_EXIT"
                            break
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            failure = "FAIL_TIMEOUT"
                            break
                        time.sleep(min(.01, remaining))
        except OSError:
            failure = failure or "FAIL_PROCESS_IO"
        finally:
            if proc is not None:
                # Remove descendants still in the owned process group, even after leader exit.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError:
                    failure = failure or "FAIL_PROCESS_CLEANUP"
                try:
                    rc = proc.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    failure = failure or "FAIL_PROCESS_CLEANUP"
                for pipe in (proc.stdout, proc.stderr):
                    try:
                        pipe.close()
                    except OSError:
                        failure = failure or "FAIL_PROCESS_CLEANUP"
    return {"classification": failure or "CAPTURED_NOT_QUALIFIED", "returncode": rc}


def browser_prepare_evidence(launch: dict, capture: dict) -> dict:
    """Inactive local staging gate; never a native or independent verdict.

    Requires a quiesced, isolated capture directory owned by this invocation.
    Failed or unsafe captures stay quarantined; no success upload path is returned.
    """
    import itertools
    import stat
    import verify_browserparity_stream as stream
    import verify_browserparity_archive as archive

    def failed(reason):
        return {"classification": reason, "success_evidence": None}

    if capture["classification"] != "CAPTURED_NOT_QUALIFIED":
        return failed(capture["classification"])
    if type(capture["returncode"]) is not int or capture["returncode"] != 0:
        return failed("FAIL_CHILD_EXIT")
    root = launch["evidence"]
    raw = root / "raw"
    require = stream.require
    try:
        require(stat.S_ISDIR(root.lstat().st_mode) and stat.S_ISDIR(raw.lstat().st_mode),
                "UNSAFE_EVIDENCE_DIRECTORY")
        entries = list(itertools.islice(root.iterdir(), 4))
        require(len(entries) == 3 and {p.name for p in entries} == {"stream.jsonl", "stderr.txt", "raw"},
                "EVIDENCE_INVENTORY")
        files = list(itertools.islice(raw.iterdir(), 97))
        require(len(files) == 96, "RAW_INVENTORY")
        total = 0
        for path in [root / "stream.jsonl", root / "stderr.txt", *files]:
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "UNSAFE_EVIDENCE_FILE")
            if path.parent == raw:
                require(archive.RAW.fullmatch("raw/" + path.name), "RAW_NAME")
                cap = stream.MAX_RAW
            elif path.name == "stream.jsonl":
                cap = stream.MAX_STREAM
            else:
                cap = archive.MAX_STDERR
            require(0 <= info.st_size <= cap and (info.st_size > 0 or path.name == "stderr.txt"),
                    "EVIDENCE_MEMBER_SIZE")
            total += info.st_size
            require(total <= archive.MAX_TOTAL, "EVIDENCE_TOTAL_SIZE")
        with (root / "stderr.txt").open("rb") as fh:
            require(not fh.read(1), "STDERR_NONEMPTY")
        with (root / "stream.jsonl").open("rb") as fh:
            data = fh.read(stream.MAX_STREAM + 1)
        pin = stream.digest(data)
        verdict = stream.evaluate(data, raw, trusted_stream_sha256=pin)
        require(verdict["run_scope"] == launch["scope"], "RUN_SCOPE_MISMATCH")
        # Only the success tree is eligible for a later reviewed retention step.
        # Exclusive parent creation prevents replacement of earlier evidence.
        success = root.with_name("browser-success-evidence")
        success.mkdir(mode=0o700, exist_ok=False)
        destination = success / "capture"
        root.rename(destination)
        return {"classification": "LOCAL_EVIDENCE_VERIFIED_NOT_QUALIFIED",
                "success_evidence": str(destination), "stream_sha256": pin,
                "stream_verdict": verdict,
                "raw_snapshot_count": verdict["raw_snapshot_count"], "uncompressed_bytes": total}
    except stream.Denied as exc:
        return failed("FAIL_EVIDENCE_" + str(exc))
    except OSError:
        return failed("FAIL_EVIDENCE_IO")


def browser_capture_candidate(p: dict, env: dict, *, cwd: Path, evidence_root: Path | None = None) -> dict:
    """Inactive local candidate; caller must qualify containment and dependencies.

    The receipt's legacy qualified flag means only local workload/oracle success.
    No independent/native verdict, upload, or admission is issued here.
    """
    launch = browser_launch_plan(p, env, evidence_root=evidence_root)
    capture = browser_capture_process(launch, cwd=cwd, env=env)
    staged = browser_prepare_evidence(launch, capture)
    if staged["classification"] != "LOCAL_EVIDENCE_VERIFIED_NOT_QUALIFIED":
        return {"classification": staged["classification"],
                "success_evidence": None, "receipt": None}
    verdict = staged["stream_verdict"]
    if (verdict["classification"] != "PASS" or
            verdict["oracle_verified"] is not True or
            verdict["run_scope"] != launch["scope"] or
            verdict["stream_sha256"] != staged["stream_sha256"] or
            not staged["success_evidence"]):
        raise contract.Denied("BROWSER_LOCAL_VERDICT_INCONSISTENT")
    receipt = {
        "schema": RECEIPT_V2,
        "assignment_id": p["assignment_id"],
        "assignment_sha256": p["assignment_sha256"],
        "authority_sha256": p["authority_sha256"],
        "profile_id": p["profile_id"],
        "nonce_sha256": hashlib.sha256(p["nonce"].encode("ascii")).hexdigest(),
        "expires_at": p["expires_at"],
        "request_path": p["profile_path"],
        "request_sha256": p["profile_sha256"],
        "requested_runner": p["runner"],
        "workload": p["workload"],
        "data_class": "public-synthetic",
        "source_sha": p["source_sha"],
        "run_id": env["GITHUB_RUN_ID"],
        "run_attempt": env["GITHUB_RUN_ATTEMPT"],
        "observed_architecture": profile.platform.machine(),
        "shape_verified": True,
        "result": verdict,
        "qualified": True,
    }
    return {"classification": staged["classification"],
            "success_evidence": staged["success_evidence"], "receipt": receipt}


def run(raw: str, source_sha: str, digest: str) -> dict:
    p = plan(raw, source_sha)
    if not re.fullmatch(r"[0-9a-f]{64}", digest) or p["assignment_sha256"] != digest:
        raise contract.Denied("ASSIGNMENT_DIGEST_DRIFT")
    if p["profile_id"] == BROWSER_PROFILE:
        browser_launch_plan(p, os.environ)
        # Never launch until the exact dependency and evidence custody path is qualified.
        raise contract.Denied("BROWSER_DEPENDENCY_CUSTODY_NOT_QUALIFIED")
    if p["profile_id"] in (profile.STUDIO_PROFILE, profile.CEDAR_PROFILE):
        native = profile.run(p["profile_path"], p["profile_sha256"], typed_assignment=True)
    else:
        native = profile.run(p["profile_path"], p["profile_sha256"])
    native.update({
        "schema": RECEIPT_V2,
        "assignment_id": p["assignment_id"],
        "assignment_sha256": p["assignment_sha256"],
        "authority_sha256": p["authority_sha256"],
        "profile_id": p["profile_id"],
        "nonce_sha256": hashlib.sha256(p["nonce"].encode("ascii")).hexdigest(),
        "expires_at": p["expires_at"],
    })
    return native


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--action", choices=["plan", "run"], required=True)
    ap.add_argument("--assignment", required=True)
    ap.add_argument("--source-sha", required=True)
    ap.add_argument("--correlation-id", required=True)
    ap.add_argument("--digest", default="")
    ap.add_argument("--github-output", default="")
    ap.add_argument("--receipt", default="")
    args = ap.parse_args()
    try:
        p = plan(args.assignment, args.source_sha)
        if (p["profile_id"] == "browserparity-chromium-fixture-v1" and
                os.environ.get("GITHUB_RUN_ATTEMPT") != "1"):
            raise contract.Denied("BROWSER_NATIVE_ATTEMPT_DENIED")
        if p["assignment_id"] != args.correlation_id:
            raise contract.Denied("NATIVE_CORRELATION_ID_MISMATCH")
        if args.action == "plan":
            if not args.github_output:
                raise contract.Denied("OUTPUT_PATH_REQUIRED")
            with open(args.github_output, "a", encoding="utf-8") as fh:
                for key, value in (
                    ("runner", p["runner"]), ("request_path", p["profile_path"]),
                    ("request_sha256", p["profile_sha256"]),
                    ("assignment_sha256", p["assignment_sha256"]),
                    ("assignment_id", p["assignment_id"]),
                ):
                    fh.write(f"{key}={value}\n")
            print("GHA_DLE_PLAN_ADMITTED=true")
            return 0
        if not args.receipt:
            raise contract.Denied("RECEIPT_PATH_REQUIRED")
        result = run(args.assignment, args.source_sha, args.digest)
        dest = Path(args.receipt)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print("GHA_DLE_WORKLOAD_QUALIFIED=" + str(result["qualified"]).lower())
        return 0 if result["qualified"] is True else 2
    except (contract.Denied, profile.Denied, OSError):
        print("GHA_DLE_ASSIGNMENT_DENIED", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
