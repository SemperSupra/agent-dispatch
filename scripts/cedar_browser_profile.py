"""Fixed Linux Cedar counter replay with no caller-supplied paths or commands."""
from __future__ import annotations

import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time


COMMIT = "6a61f2dbbe95cc5e5378846c65a04db1054c9af4"
FIXTURE = "29a38df816a1ec53e1cb9bafe57cb254f03c7507979b5550fee00f8c09457d34"
FILES = {
    ".gitattributes": "a79691a93b46e49ce460c26ef22afcc03d6eca1e63bf2edbc20e96159510f6c9",
    "check.cjs": "3c8c7b99cf76b30c9cb5707a4564bde56a096a88f49111552a3cd5b018d287d9",
    "fixture.html": FIXTURE,
}


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


def _alarm(signum, frame):
    raise TimeoutError


def _stage(folder, deadline):
    # An idle socket timeout alone cannot bound stalled DNS or a slow stream.
    if not hasattr(signal, "setitimer"):  # Offline tests on non-Linux hosts.
        return _fetch(folder, deadline)
    if signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
        raise ValueError
    previous = signal.signal(signal.SIGALRM, _alarm)
    try:
        signal.setitimer(signal.ITIMER_REAL, min(30, _remaining(deadline)))
        _fetch(folder, deadline)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _fetch(folder, deadline):
    folder.mkdir()
    for name, digest in FILES.items():
        # Direct public HTTPS only. Never follow redirects or send credentials.
        conn = http.client.HTTPSConnection("raw.githubusercontent.com",
                                           timeout=min(10, _remaining(deadline)))
        try:
            conn.request("GET", f"/SemperSupra/cedar/{COMMIT}/browser-smoke/{name}")
            response = conn.getresponse()
            if response.status != 200:
                raise ValueError
            raw = response.read(4097)
        finally:
            conn.close()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError
        (folder / name).write_bytes(raw)


def _run(argv, cwd, env, deadline):
    with subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          start_new_session=True) as proc:
        try:
            output, _ = proc.communicate(timeout=_remaining(deadline))
        finally:
            # Include browser children on timeout or a failed Node assertion.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if proc.returncode != 0 or len(output) > 1024:
            raise ValueError
        return output.decode("ascii").strip()


def _unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError
    return dict(pairs)


def _trial(directory, deadline):
    _stage(directory / "browser-smoke", deadline)
    node = shutil.which("node")
    chrome = shutil.which("google-chrome")
    if not node or not chrome:
        raise ValueError
    env = {"HOME": str(directory), "TMPDIR": str(directory),
           "PATH": os.pathsep.join((str(Path(chrome).parent), "/usr/bin", "/bin"))}
    node_version = _run([node, "--version"], directory, env, deadline)
    version = re.fullmatch(r"v([1-9][0-9]{0,2})\.[0-9]+\.[0-9]+", node_version)
    if not version or int(version[1]) < 22:
        raise ValueError
    chrome_version = _run([chrome, "--version"], directory, env, deadline)
    if not re.fullmatch(r"Google Chrome [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+", chrome_version):
        raise ValueError

    cmd = [node, "browser-smoke/check.cjs"]
    controls = json.loads(_run([*cmd, "--unit"], directory, env, deadline), object_pairs_hook=_unique)
    if (controls != {"mode": "logic-only", "cases": 3, "sha256": FIXTURE}
            or type(controls["cases"]) is not int):
        raise ValueError
    # The pinned check starts ten fresh profiles with a 20s deadline per launch.
    smoke = json.loads(_run(cmd, directory, env, deadline), object_pairs_hook=_unique)
    if not isinstance(smoke, dict):
        raise ValueError
    elapsed = smoke.get("elapsedMs")
    if (type(elapsed) is not int or not 0 <= elapsed <= 300000
            or smoke != {"mode": "headless-chrome", "os": "linux", "sha256": FIXTURE,
                         "trials": 10, "status": "passed", "elapsedMs": elapsed}
            or type(smoke["trials"]) is not int or any(directory.glob("counter-*"))):
        raise ValueError
    return {"node_version": node_version, "chrome_version": chrome_version,
            "fixture_sha256": FIXTURE, "controls": 3, "trials": 10, "elapsed_ms": elapsed}


def execute(root: Path, timeout: int) -> dict:
    """Only for the first native Linux attempt of the fixed typed assignment."""
    failed = {"classification": "CEDAR_SMOKE_FAILED", "oracle_verified": False}
    if (type(timeout) is not int or timeout != 300 or sys.platform != "linux"
            or os.geteuid() == 0 or os.environ.get("GITHUB_RUN_ATTEMPT") != "1"):
        return failed
    deadline = time.monotonic() + timeout
    try:
        with tempfile.TemporaryDirectory(prefix="cedar-") as temp:
            directory = Path(temp)
            result = _trial(directory, deadline)
        _remaining(deadline)
        if directory.exists():
            return failed
    except (OSError, ValueError, RecursionError, http.client.HTTPException, subprocess.SubprocessError):
        return failed
    return {"classification": "PASS", **result, "fixture_retired": True, "oracle_verified": True}
