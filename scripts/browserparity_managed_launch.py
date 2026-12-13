"""Run the held fixture inside an independently reviewed worker envelope.

The supervisor owns the immutable source and hash-checked wheel staging, and
must verify the container, mounts and browser sandbox separately. The active
workflow and public assignment CLI do not call this review-only library.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import sys
import tempfile

import browserparity_artifact_export as export
import gha_assignment_execute as producer


_PYTHON = Path("/opt/bp-python/python")
_PYTHON_LIB = Path("/opt/bp-python/lib/python3.12")
_WHEELS = Path("/opt/pw")
_BROWSERS = Path("/opt/bp-browsers")
_CHROMIUM = _BROWSERS / "chromium_headless_shell-1234/chrome-headless-shell-linux64/chrome-headless-shell"
_EXECUTABLES = {
    _PYTHON: "6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410",
    _CHROMIUM: "e11fc9ce65c96313476f7ee9844b6fb6a9220fb048693cfe9eee00acf4170a9f",
}


def _require(condition, code):
    if not condition:
        raise producer.contract.Denied(code)


def _require_isolation():
    try:
        devices = Path("/proc/net/dev").read_text().splitlines()[2:]
        interfaces = {line.partition(":")[0].strip() for line in devices}
        ipv4 = Path("/proc/net/route").read_text().splitlines()
        ipv6 = Path("/proc/net/ipv6_route").read_text().splitlines()
        status = dict(line.split(":\t", 1) for line in Path("/proc/self/status").read_text().splitlines()
                      if ":\t" in line)
        unprivileged = all(int(status[key], 16) == 0 for key in ("CapEff", "CapPrm", "CapBnd"))
        state_ok = (
            os.getuid() != 0 and unprivileged and status["NoNewPrivs"] == "1"
            and status["Seccomp"] == "2" and interfaces == {"lo"} and len(ipv4) == 1
            and all(line.split()[-1] == "lo" for line in ipv6)
        )
    except (OSError, KeyError, ValueError, IndexError) as exc:
        raise producer.contract.Denied("BROWSER_WORKER_ISOLATION_DENIED") from exc
    _require(state_ok, "BROWSER_WORKER_ISOLATION_DENIED")


def _require_runtime(cwd):
    _require(Path(sys.executable) == _PYTHON, "BROWSER_WORKER_RUNTIME_DENIED")
    try:
        for path in (cwd, _WHEELS, _PYTHON_LIB, *_EXECUTABLES):
            _require(path.resolve(strict=True) == path and os.statvfs(path).f_flag & os.ST_RDONLY,
                     "BROWSER_WORKER_RUNTIME_DENIED")
        for path, digest in _EXECUTABLES.items():
            with path.open("rb") as stream:
                _require(hashlib.file_digest(stream, "sha256").hexdigest() == digest,
                         "BROWSER_WORKER_RUNTIME_DENIED")
    except (OSError, RuntimeError) as exc:
        raise producer.contract.Denied("BROWSER_WORKER_RUNTIME_DENIED") from exc


def launch_browser_fixture(raw_assignment, *, assignment_id, reviewed_source_sha,
                           expected_assignment_sha256, worker_metadata, evidence_root):
    """Run one verified owned fixture and return the separate local export roles."""
    started = datetime.now(timezone.utc)
    plan = producer.contract.admit(raw_assignment, trusted_source_sha=reviewed_source_sha, now=started)
    _require(plan["assignment_id"] == assignment_id, "ASSIGNMENT_CORRELATION_MISMATCH")
    _require(plan["assignment_sha256"] == expected_assignment_sha256, "ASSIGNMENT_DIGEST_DRIFT")
    native = {key: worker_metadata.get(key, "") for key in
              ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_ARCH")}
    _require(evidence_root is not None, "BROWSER_EVIDENCE_ROOT_DENIED")
    producer.browser_launch_plan(plan, native, evidence_root=evidence_root)
    _require_isolation()
    cwd = producer.profile.ROOT
    _require_runtime(cwd)
    _require(not any(evidence_root.iterdir()), "BROWSER_EVIDENCE_ROOT_DIRTY")
    with tempfile.TemporaryDirectory(prefix="bp-browser-home-", dir="/tmp") as home:
        child = {
            **native,
            "HOME": home, "XDG_CACHE_HOME": home + "/cache", "XDG_CONFIG_HOME": home + "/config",
            "PATH": "/usr/bin:/bin", "PYTHONPATH": str(_WHEELS), "PYTHONHOME": str(_PYTHON.parent),
            "PLAYWRIGHT_BROWSERS_PATH": str(_BROWSERS),
        }
        candidate = producer.browser_capture_candidate(plan, child, cwd=cwd, evidence_root=evidence_root)
        return export.prepare_artifact_export(
            raw_assignment, reviewed_source_sha, expected_assignment_sha256,
            evidence_root=evidence_root, candidate=candidate, worker_metadata=native,
            local_started_at=started.strftime("%Y-%m-%dT%H:%M:%SZ"),
        )
