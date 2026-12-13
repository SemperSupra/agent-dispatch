"""Held caller for the existing typed BrowserParity capture step."""
from __future__ import annotations

from collections.abc import Mapping
import os
from pathlib import Path
import re
import subprocess
import sys


_REPOSITORY = "SemperSupra/agent-dispatch"
_REPOSITORY_ID = "1350205857"
_REF = "refs/heads/main"
_WORKFLOW = f"{_REPOSITORY}/.github/workflows/gha-typed-public-cpu.yml@{_REF}"
_SIDECAR_ACTOR_ID = "324390518"
_GIT_ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_OPTIONAL_LOCKS": "0"}
_SHA = re.compile(r"[0-9a-f]{40}")
_RUN_ID = re.compile(r"[1-9][0-9]{0,19}")


def _git(workspace: Path, *args: str) -> bytes:
    return subprocess.run(
        ("/usr/bin/git", "-C", str(workspace), *args), env=_GIT_ENV,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=8, check=True,
    ).stdout


def run_approved_stage(
    env: Mapping[str, str], *, reviewed_source_sha: str,
    admitted_assignment_id: str, admitted_assignment_sha256: str, admitted_run_id: str,
    runtime_stage: Path, expected_manifest_sha256: str, phase=None,
    approved_snapshot: Path | None = None, managed_runtime=None, work_deadline_ns: int | None = None,
) -> None:
    """Run after the protected caller supplies independently verified scope and stage.

    The route checks bind native runner values to that scope. They do not
    derive approval or a stage pin from workflow inputs or from local bytes.
    """
    import browserparity_host_supervisor as supervisor
    import browserparity_release_outputs as release
    import gha_assignment_execute as producer

    notify = phase if phase is not None else lambda _: None
    notify("bind_managed_route")
    native = {
        "GITHUB_SHA": env.get("GITHUB_SHA", ""), "GITHUB_RUN_ID": env.get("GITHUB_RUN_ID", ""),
        "GITHUB_RUN_ATTEMPT": env.get("GITHUB_RUN_ATTEMPT", ""), "RUNNER_ARCH": env.get("RUNNER_ARCH", ""),
    }
    if not (_SHA.fullmatch(reviewed_source_sha) and _RUN_ID.fullmatch(admitted_run_id)
            and native == {"GITHUB_SHA": reviewed_source_sha, "GITHUB_RUN_ID": admitted_run_id,
                           "GITHUB_RUN_ATTEMPT": "1", "RUNNER_ARCH": "X64"}
            and env.get("GITHUB_WORKFLOW_SHA") == reviewed_source_sha
            and env.get("GITHUB_WORKFLOW_REF") == _WORKFLOW and env.get("GITHUB_REF") == _REF
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("GITHUB_ACTOR_ID") == _SIDECAR_ACTOR_ID
            and env.get("GITHUB_REPOSITORY") == _REPOSITORY and env.get("GITHUB_REPOSITORY_ID") == _REPOSITORY_ID
            and env.get("RUNNER_OS") == "Linux"):
        raise producer.contract.Denied("BROWSER_WORKFLOW_NATIVE_ROUTE_DENIED")

    notify("verify_managed_checkout")
    workspace = Path(env.get("GITHUB_WORKSPACE", ""))
    runner_temp = Path(env.get("RUNNER_TEMP", ""))
    output_file = Path(env.get("GITHUB_OUTPUT", ""))
    try:
        if (workspace.resolve(strict=True) != workspace
                or not runner_temp.is_absolute() or not output_file.is_absolute()):
            raise producer.contract.Denied("BROWSER_WORKFLOW_CHECKOUT_DENIED")
        if approved_snapshot is None:
            if (managed_runtime is not None or workspace != producer.profile.ROOT
                    or _git(workspace, "rev-parse", "--show-toplevel", "HEAD")
                    != f"{workspace}\n{reviewed_source_sha}\n".encode()
                    or _git(workspace, "status", "--porcelain=v1", "--untracked-files=normal",
                            "--ignore-submodules=none")):
                raise producer.contract.Denied("BROWSER_WORKFLOW_CHECKOUT_DENIED")
        elif (approved_snapshot != producer.profile.ROOT or approved_snapshot == runner_temp
              or not approved_snapshot.is_relative_to(runner_temp)
              or approved_snapshot.resolve(strict=True) != approved_snapshot
              or (approved_snapshot.stat().st_mode & 0o777) != 0o500
              or approved_snapshot.stat().st_uid != os.getuid()):
            raise producer.contract.Denied("BROWSER_WORKFLOW_CHECKOUT_DENIED")
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        raise producer.contract.Denied("BROWSER_WORKFLOW_CHECKOUT_DENIED") from exc

    notify("verify_managed_assignment")
    raw = env.get("BP_ASSIGNMENT", "")
    plan = producer.plan(raw, reviewed_source_sha)
    if (env.get("BP_ASSIGNMENT_ID") != admitted_assignment_id
            or plan["assignment_id"] != admitted_assignment_id
            or env.get("BP_ASSIGNMENT_SHA256") != admitted_assignment_sha256
            or plan["assignment_sha256"] != admitted_assignment_sha256):
        raise producer.contract.Denied("BROWSER_WORKFLOW_ASSIGNMENT_DENIED")
    producer.browser_launch_plan(plan, native)

    runtime_options = {"managed_runtime": managed_runtime} if managed_runtime is not None else {}
    if work_deadline_ns is not None:
        runtime_options["work_deadline_ns"] = work_deadline_ns
    outputs = supervisor.supervise_browser_fixture(
        raw, assignment_id=admitted_assignment_id, reviewed_source_sha=reviewed_source_sha,
        expected_assignment_sha256=admitted_assignment_sha256, worker_metadata=native,
        runtime_stage=runtime_stage, expected_manifest_sha256=expected_manifest_sha256,
        runner_temp=runner_temp, phase=phase, **runtime_options,
    )
    notify("publish_managed_step_outputs")
    if managed_runtime is None:
        release.append_native_step_outputs(outputs, output_file, runner_temp)
    else:
        release.append_native_step_outputs(outputs, output_file, runner_temp, managed_receipt=True)


if __name__ == "__main__":
    # The protected runtime supplier is not installed on this workflow.
    print("BROWSER_MANAGED_STAGE_CUSTODY_NOT_QUALIFIED", file=sys.stderr)
    raise SystemExit(2)
