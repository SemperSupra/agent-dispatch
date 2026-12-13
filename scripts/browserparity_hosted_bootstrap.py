"""Compose the reviewed BrowserParity host bootstrap under protected admission.

A verified host entry must load this module and the source snapshot verifier
from approved Git objects. This library accepts the already authenticated
original occurrence as explicit inputs. The workflow entry remains held.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time


_REPOSITORY = "SemperSupra/agent-dispatch"
_REF = "refs/heads/main"
_FIXED_NATIVE = {
    "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
    "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REPOSITORY": _REPOSITORY,
    "GITHUB_REPOSITORY_ID": "1350205857", "GITHUB_REF": _REF,
    "GITHUB_WORKFLOW_REF": f"{_REPOSITORY}/.github/workflows/gha-typed-public-cpu.yml@{_REF}",
    "GITHUB_ACTOR_ID": "324390518", "GITHUB_RUN_ATTEMPT": "1", "RUNNER_ARCH": "X64", "RUNNER_OS": "Linux",
}
_ID = re.compile(r"[a-z0-9][a-z0-9-]{2,79}")
_SHA = re.compile(r"[0-9a-f]{40}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_RUN = re.compile(r"[1-9][0-9]{0,19}")
_NS = 10**9
# The hosted step uses a separate 60-second margin against its outer Actions job.
# Once the worker is known, state readback and retirement retain this separate tail.
_HOSTED_TAIL_SECONDS = 60


class BootstrapDenied(ValueError):
    """No bootstrap effects were authorized for the observed scope."""


def _check_native(env, source, assignment_id, assignment_digest, run_id):
    if not (sys.platform == "linux" and os.getuid() > 0 and sys.flags.isolated and sys.dont_write_bytecode
            and all(env.get(key) == value for key, value in _FIXED_NATIVE.items())
            and _SHA.fullmatch(source) and _ID.fullmatch(assignment_id)
            and _DIGEST.fullmatch(assignment_digest) and _RUN.fullmatch(run_id)
            and source == env.get("GITHUB_SHA") == env.get("GITHUB_WORKFLOW_SHA")
            and env.get("BP_ASSIGNMENT_ID") == assignment_id
            and env.get("BP_ASSIGNMENT_SHA256") == assignment_digest
            and env.get("GITHUB_RUN_ID") == run_id):
        raise BootstrapDenied("BROWSER_BOOTSTRAP_NATIVE_SCOPE_DENIED")
    raw = env.get("BP_ASSIGNMENT", "")
    if (not isinstance(raw, str) or not raw.isascii() or not 10 <= len(raw) <= 8192
            or sha256(raw.encode("ascii")).hexdigest() != assignment_digest):
        raise BootstrapDenied("BROWSER_BOOTSTRAP_ASSIGNMENT_BYTES_DENIED")
    workspace, temp = (Path(env.get(key, "")) for key in ("GITHUB_WORKSPACE", "RUNNER_TEMP"))
    try:
        for directory in (workspace, temp):
            info = directory.lstat()
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022
                    or directory.resolve(strict=True) != directory):
                raise BootstrapDenied("BROWSER_BOOTSTRAP_NATIVE_PATH_DENIED")
    except (OSError, RuntimeError) as exc:
        raise BootstrapDenied("BROWSER_BOOTSTRAP_NATIVE_PATH_DENIED") from exc
    if workspace == temp or workspace.is_relative_to(temp) or temp.is_relative_to(workspace):
        raise BootstrapDenied("BROWSER_BOOTSTRAP_NATIVE_PATH_DENIED")
    return workspace, temp


def _require_work_time(deadline_ns, seconds=0):
    if deadline_ns is not None and time.monotonic_ns() + seconds * _NS >= deadline_ns:
        raise BootstrapDenied("BROWSER_HOSTED_WORK_CUTOFF_DENIED")


def _work_deadline(job_deadline_ns, expires_at):
    if job_deadline_ns is None:
        return None
    remaining = (datetime.fromisoformat(expires_at) - datetime.now(timezone.utc)).total_seconds()
    return min(job_deadline_ns - _HOSTED_TAIL_SECONDS * _NS, time.monotonic_ns() + int(remaining * _NS))


def run_protected_bootstrap(
    env: Mapping[str, str], *, reviewed_source_sha: str, admitted_assignment_id: str,
    admitted_assignment_sha256: str, admitted_run_id: str, permit_mcr_pull: bool = False,
    job_deadline_ns: int | None = None,
) -> None:
    """Stage and run once when the protected entry authenticates this native occurrence."""
    if type(permit_mcr_pull) is not bool:
        raise BootstrapDenied("BROWSER_BOOTSTRAP_IMAGE_AUTHORITY_DENIED")
    workspace, runner_temp = _check_native(
        env, reviewed_source_sha, admitted_assignment_id, admitted_assignment_sha256, admitted_run_id,
    )
    if job_deadline_ns is not None:
        if type(job_deadline_ns) is not int:
            raise BootstrapDenied("BROWSER_HOSTED_WORK_CUTOFF_DENIED")
        _require_work_time(job_deadline_ns, _HOSTED_TAIL_SECONDS)
    from browserparity_source_snapshot import materialize_reviewed_source

    workspace_lock = runner_temp / f"browserparity-preflight-{admitted_run_id}-1"
    workspace_lock.mkdir(mode=0o700, exist_ok=False)
    snapshot = workspace_lock / "source"
    materialize_reviewed_source(workspace, snapshot, reviewed_source_sha)

    scripts = snapshot / "scripts"
    for module in scripts.glob("*.py"):
        if module.stem in sys.modules and module.stem not in {__name__, "browserparity_source_snapshot"}:
            raise BootstrapDenied("BROWSER_BOOTSTRAP_IMPORT_CACHE_DENIED")
    sys.path.insert(0, str(scripts))
    try:
        _run_snapshot(env, snapshot, workspace_lock, reviewed_source_sha, admitted_assignment_id,
                      admitted_assignment_sha256, admitted_run_id, permit_mcr_pull, job_deadline_ns)
    finally:
        sys.path.remove(str(scripts))


def _run_snapshot(env, snapshot, workspace_lock, source, assignment_id, assignment_sha, run_id, permit_mcr_pull,
                  job_deadline_ns=None):
    import browserparity_host_supervisor as supervisor
    import browserparity_runtime_acquire as acquire
    import browserparity_runtime_prepare as prepare
    import browserparity_runtime_witness as witness
    import browserparity_workflow_stage as workflow
    import gha_assignment_execute as producer
    import lifecycle_events as events

    @events.operation("execution", "verify_preimport_source", component="browserparity-host")
    def execute():
        events.bind_native_run(run_id, 1)
        events.bind_assignment_source(assignment_sha, source)
        events.phase("verify_managed_assignment")
        plan = producer.plan(env["BP_ASSIGNMENT"], source)
        if (plan["profile_id"] != producer.BROWSER_PROFILE or plan["assignment_id"] != assignment_id
                or plan["assignment_sha256"] != assignment_sha):
            raise BootstrapDenied("BROWSER_BOOTSTRAP_ASSIGNMENT_SCOPE_DENIED")
        work_deadline_ns = _work_deadline(job_deadline_ns, plan.get("expires_at"))
        _require_work_time(work_deadline_ns)
        lock = prepare._lock(snapshot)
        runner_image = witness.bind_runner_image(env)
        events.phase("verify_managed_oci_image")
        # Cold pull plus version/identity reads, or the three warm identity reads.
        _require_work_time(work_deadline_ns, 148 if permit_mcr_pull else 36)
        with tempfile.TemporaryDirectory(prefix="browser-oci-", dir=workspace_lock) as scratch:
            engine = supervisor._Docker(scratch)
            operation = witness.populate_reviewed_oci if permit_mcr_pull else witness.check_host_lock
            operation(engine, lock, image_reference=supervisor._IMAGE_REFERENCE, image_digest=supervisor._IMAGE,
                      platform_digest=supervisor._PLATFORM_IMAGE)
        inputs = workspace_lock / "inputs"
        if work_deadline_ns is not None:
            _require_work_time(work_deadline_ns, acquire._TIMEOUT)
        acquire.acquire_locked_inputs(lock, inputs, phase=events.phase)
        stage = workspace_lock / "runtime"
        if work_deadline_ns is not None:
            _require_work_time(work_deadline_ns, len(lock["debs"]) * 30)
        seal = prepare.prepare_locked_runtime(snapshot, inputs, stage, source, phase=events.phase)
        _require_work_time(work_deadline_ns)
        deadline_options = {} if work_deadline_ns is None else {"work_deadline_ns": work_deadline_ns}
        workflow.run_approved_stage(
            env, reviewed_source_sha=source, admitted_assignment_id=assignment_id,
            admitted_assignment_sha256=assignment_sha, admitted_run_id=run_id,
            runtime_stage=stage, expected_manifest_sha256=seal, phase=events.phase,
            approved_snapshot=snapshot, managed_runtime=(lock, runner_image), **deadline_options,
        )

    execute()


if __name__ == "__main__":
    print("BROWSER_PROTECTED_BOOTSTRAP_NOT_ACTIVATED", file=sys.stderr)
    raise SystemExit(2)
