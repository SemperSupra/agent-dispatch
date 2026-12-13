"""Fixed public Tool Belt workcell for the reviewed typed CPU executor."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


PROFILE = "toolbelt-m1-anchored-timeline-v1"
REQUEST = f"requests/gha/{PROFILE}.json"
EVIDENCE = "toolbelt-timeline.json"
HARNESS_COMMIT = "28e92309c5f41a8a33903ece1a50158e7187994a"
FOUNDRY_COMMIT = "e1fa77ef7d0e233996a64d351b7caf0329df3d05"
HARNESS_PATH = "experiments/mcp-toolbelt-timeline/qualify.py"
IMAGE = "cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b"
CONTAINER = "m1-foundry-handler-timeline"
NETWORK = "m1-foundry-handler-timeline-net"
GOLD_EVIDENCE_SHA256 = "b38ca110d996b3c5bf01eac273172da0986475aa729208e40e8cdf152eeb9ea1"
MAX_EVIDENCE_BYTES = 32768
HARNESS_BLOBS = {
    HARNESS_PATH: "2c2a4c2da22a157a4f09bb8c71c06ad6425da8f4",
    "experiments/mcp-jwt-authz/fixture.py": "3e3dddfc86dd77d9b52d90df14f585090793e200",
    "experiments/mcp-jwt-authz/make_issuer.py": "e902befc818b583f336d09d0915c907678d27816",
}
FOUNDRY_BLOBS = {
    "tools/foundry_operation_anchor.py": "da5ee3701ab74e2399aef997d29b8f9b8b4f7b42",
    "tools/foundry_operation_journal.py": "d39785ec16f2a67cf31e17885482849b919acca6",
    "tools/foundry_operation_timeline_tool.py": "563687d1a885de9d7747d8c2b1f0cbd59fc1c68d",
}


def _process(argv, *, env, deadline, check=True, capture=False):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired(argv, 0)
    return subprocess.run(
        argv, env=env, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
        timeout=remaining, check=check,
    )


def _checkout(destination, repository, commit, blobs, *, env, deadline):
    destination.mkdir()
    git = ["git", "-C", str(destination)]
    options = {"env": env, "deadline": deadline}
    _process([*git, "init", "--quiet"], **options)
    _process([*git, "fetch", "--quiet", "--depth=1", "--no-tags",
              f"https://github.com/SemperSupra/{repository}.git", commit], **options)
    _process([*git, "checkout", "--quiet", "--detach", "FETCH_HEAD"], **options)
    actual = _process([*git, "rev-parse", "HEAD"], capture=True, **options).stdout.strip()
    if actual != commit.encode():
        raise ValueError("fixed Tool Belt source mismatch")
    for path, digest in blobs.items():
        actual = _process([*git, "hash-object", path], capture=True, **options).stdout.strip()
        if actual != digest.encode():
            raise ValueError("fixed Tool Belt blob mismatch")


def fixtures_absent(*, env, deadline):
    """Observe exact fixture names after the harness exits."""
    for command in (
        ["docker", "ps", "-aq", "--filter", f"name=^/{CONTAINER}$"],
        ["docker", "network", "ls", "-q", "--filter", f"name=^{NETWORK}$"],
    ):
        if _process(command, env=env, deadline=deadline, capture=True).stdout.strip():
            return False
    return True


def retirement_check():
    with tempfile.TemporaryDirectory(prefix="toolbelt-docker-check-") as directory:
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "DOCKER_HOST": "unix:///var/run/docker.sock",
            "DOCKER_CONFIG": directory,
        }
        try:
            return fixtures_absent(env=env, deadline=time.monotonic() + 10)
        except (OSError, subprocess.SubprocessError):
            return False


def execute(root: Path, timeout: int) -> dict:
    result = {"classification": "FAIL_TOOLBELT_RUNTIME", "oracle_verified": False}
    destination = root / ".gha-typed" / EVIDENCE
    with tempfile.TemporaryDirectory(prefix="toolbelt-typed-") as directory:
        temp = Path(directory)
        docker_config = temp / "docker"
        docker_config.mkdir()
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "DOCKER_HOST": "unix:///var/run/docker.sock",
            "DOCKER_CONFIG": str(docker_config),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        deadline = time.monotonic() + timeout
        try:
            if not fixtures_absent(env=env, deadline=deadline):
                return {"classification": "FAIL_TOOLBELT_FIXTURE_ALREADY_PRESENT", "oracle_verified": False}
            harness = temp / "harness"
            foundry = temp / "foundry"
            _checkout(harness, "agent-dispatch", HARNESS_COMMIT, HARNESS_BLOBS, env=env, deadline=deadline)
            _checkout(foundry, "truenas-app-foundry", FOUNDRY_COMMIT, FOUNDRY_BLOBS, env=env, deadline=deadline)
            _process(["docker", "pull", IMAGE], env=env, deadline=deadline)
            output = temp / EVIDENCE
            completed = _process(
                [sys.executable, str(harness / HARNESS_PATH), "--foundry", str(foundry), "--out", str(output)],
                env=env, deadline=deadline - 10, check=False,
            )
            if output.is_symlink() or not output.is_file() or output.stat().st_size > MAX_EVIDENCE_BYTES:
                return result
            raw = output.read_bytes()
            destination.parent.mkdir(exist_ok=True)
            with destination.open("xb") as receipt:
                receipt.write(raw)
            digest = hashlib.sha256(raw).hexdigest()
            if not fixtures_absent(env=env, deadline=deadline):
                return {"classification": "FAIL_TOOLBELT_FIXTURE_RETIREMENT", "oracle_verified": False}
            if completed.returncode != 0 or digest != GOLD_EVIDENCE_SHA256:
                return {"classification": "FAIL_TOOLBELT_ORACLE", "oracle_verified": False}
            return {
                "classification": "PASS",
                "oracle_verified": True,
                "fixture_retired": True,
                "runtime_evidence_sha256": digest,
                "harness_commit": HARNESS_COMMIT,
                "foundry_commit": FOUNDRY_COMMIT,
            }
        except subprocess.TimeoutExpired:
            return {"classification": "FAIL_TOOLBELT_TIMEOUT", "oracle_verified": False}
        except (OSError, ValueError, subprocess.CalledProcessError):
            return result


if __name__ == "__main__":
    retired = retirement_check()
    print("GHA_TOOLBELT_RUNTIME_RETIREMENT=" + ("PASS" if retired else "FAIL"))
    raise SystemExit(0 if retired else 2)
