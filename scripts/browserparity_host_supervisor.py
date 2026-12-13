"""Held Linux host supervisor for one reviewed BrowserParity fixture worker.

Callers own the approved runtime stage pin and qualified local Docker host.
The managed workflow does not invoke this module. It returns upload roles
only after successful worker exit, retirement and local export validation.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import tempfile
import time

import browserparity_release_outputs as release
import browserparity_runtime_stage as runtime
import gha_assignment_execute as producer


_IMAGE = "sha256:2dfc17e08e8db54678ec965ce9ffb4100be0aa68135774d761bac9035ceb6668"
_PLATFORM_IMAGE = "sha256:a5e6a24e8caf6493a0edd144dd15df5535b8255c3cea5b53a51a22a3abd2c2f0"
_IMAGE_REFERENCE = "mcr.microsoft.com/playwright/mcp@" + _IMAGE
_ENGINE = ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock")
_BOOTSTRAP = (
    "import runpy,sys;"
    "sys.path[:0]=['/opt/pw','/opt/local-fixture/scripts'];"
    "runpy.run_path('/opt/local-fixture/scripts/browserparity_worker_entry.py',run_name='__main__')"
)
_ROLES = {
    "fixture": "/opt/local-fixture", "wheels": "/opt/pw", "python": "/opt/bp-python",
    "browser": "/opt/bp-browsers",
}
_METADATA = ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_ARCH")
_LIMIT = 65536


def _require(condition, code):
    if not condition:
        raise producer.contract.Denied(code)


class _Docker:
    def __init__(self, scratch):
        self.environment = {"PATH": "/usr/bin:/bin", "HOME": scratch, "DOCKER_CONFIG": scratch}

    def run(self, *args, data=b"", timeout=12, limit=_LIMIT):
        """Collect a bounded response without forwarding Docker or worker errors."""
        with tempfile.TemporaryFile() as request:
            request.write(data)
            request.seek(0)
            try:
                process = subprocess.Popen(
                    (*_ENGINE, *args), stdin=request, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, env=self.environment, start_new_session=True,
                )
            except OSError as exc:
                raise producer.contract.Denied("BROWSER_HOST_DOCKER_UNAVAILABLE") from exc
            with process, selectors.DefaultSelector() as selector:
                try:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    deadline = time.monotonic() + timeout
                    output = bytearray()
                    while True:
                        remaining = deadline - time.monotonic()
                        _require(remaining > 0 and selector.select(remaining),
                                 "BROWSER_HOST_DOCKER_ACK_UNKNOWN")
                        chunk = os.read(process.stdout.fileno(), min(65536, limit - len(output) + 1))
                        if not chunk:
                            break
                        output.extend(chunk)
                        _require(len(output) <= limit, "BROWSER_HOST_DOCKER_OUTPUT_LIMIT")
                    _require(process.wait(timeout=max(0, deadline - time.monotonic())) == 0,
                             "BROWSER_HOST_DOCKER_FAILED")
                    return bytes(output)
                except subprocess.TimeoutExpired as exc:
                    raise producer.contract.Denied("BROWSER_HOST_DOCKER_ACK_UNKNOWN") from exc
                finally:
                    if process.poll() is None:
                        process.kill()


def _json(raw):
    try:
        return json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise producer.contract.Denied("BROWSER_HOST_DOCKER_RESPONSE_INVALID") from exc


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode() + b"\n"


def _host_path(path):
    _require(path.is_absolute() and path.resolve(strict=True) == path
             and not any(char in str(path) for char in ",\0\n\r"), "BROWSER_HOST_PATH_DENIED")
    return str(path)


def _assert_image(engine):
    image = engine.run("image", "inspect", "--platform", "linux/amd64",
                       "--format", "{{.Id}} {{.Os}} {{.Architecture}}", _IMAGE_REFERENCE)
    _require(image.strip() == f"{_PLATFORM_IMAGE} linux amd64".encode("ascii"), "BROWSER_HOST_IMAGE_MISMATCH")


def _assert_container(doc, cid, name, user, mounts, policy, *, expected_image=_IMAGE):
    host, config, state = doc["HostConfig"], doc["Config"], doc["State"]
    expected = {"NetworkMode": "none", "ReadonlyRootfs": True, "Privileged": False, "CapDrop": ["ALL"],
                "Memory": 768 * 1024**2, "NanoCpus": 2 * 10**9, "PidsLimit": 120,
                "ShmSize": 128 * 1024**2, "Init": True, "Tmpfs": {"/tmp": "rw,nosuid,nodev,size=160m"}}
    _require(all(host.get(key) == value for key, value in expected.items()) and not host.get("CapAdd"),
             "BROWSER_HOST_CONTAINER_CONFIG_DENIED")
    options = host.get("SecurityOpt") or []
    seccomp = [value.removeprefix("seccomp=") for value in options if value.startswith("seccomp=")]
    _require(len(options) == 2 and "no-new-privileges:true" in options
             and len(seccomp) == 1 and _json(seccomp[0]) == policy,
             "BROWSER_HOST_CONTAINER_SECURITY_DENIED")
    paths = [(item["Type"], item["Source"], item["Destination"], item["RW"]) for item in doc["Mounts"]]
    _require(sorted(paths) == sorted(("bind", str(path), dest, dest == "/export") for dest, path in mounts.items()),
             "BROWSER_HOST_CONTAINER_MOUNTS_DENIED")
    _require(doc["Id"] == cid and doc["Name"] == "/" + name and doc["Image"] == expected_image
             and config["User"] == user and config["Entrypoint"] == ["/opt/bp-python/python"]
             and config["Cmd"] == ["-I", "-B", "-c", _BOOTSTRAP] and state["Status"] == "created",
             "BROWSER_HOST_CONTAINER_IDENTITY_DENIED")


def _create(engine, name, user, mounts, seccomp):
    mount_args = []
    for dest, path in mounts.items():
        spec = f"type=bind,source={_host_path(path)},target={dest}"
        if dest != "/export":
            spec += ",readonly"
        mount_args.extend(("--mount", spec))
    cid = engine.run("create", "--name", name, "--interactive", "--init", "--pull", "never",
                     "--platform", "linux/amd64", "--network", "none", "--read-only", "--log-driver", "none", "--user", user,
                     "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                     "--security-opt", f"seccomp={_host_path(seccomp)}", "--memory", "768m",
                     "--pids-limit", "120", "--cpus", "2", "--shm-size", "128m",
                     "--tmpfs", "/tmp:rw,nosuid,nodev,size=160m", *mount_args,
                     "--entrypoint", "/opt/bp-python/python", _IMAGE_REFERENCE, "-I", "-B", "-c", _BOOTSTRAP).strip().decode("ascii")
    _require(re.fullmatch(r"[a-f0-9]{64}", cid), "BROWSER_HOST_CREATE_ACK_UNKNOWN")
    return cid


def _retire(engine, cid, name):
    args = ("container", "ls", "--all", "--no-trunc", "--filter", f"id={cid}", "--format", "{{.ID}} {{.Names}}")
    matching = engine.run(*args).strip()
    if matching:
        _require(matching == f"{cid} {name}".encode("ascii"), "BROWSER_HOST_RETIREMENT_IDENTITY_DENIED")
        engine.run("container", "rm", "--force", cid)
        _require(not engine.run(*args).strip(), "BROWSER_HOST_RETIREMENT_UNVERIFIED")


_ATTACH_TIMEOUT = 250
_CREATE_AND_INSPECT_SECONDS = 24


def _require_worker_headroom(deadline_ns, seconds):
    if deadline_ns is not None:
        _require(type(deadline_ns) is int and time.monotonic_ns() + seconds * 10**9 < deadline_ns,
                 "BROWSER_HOST_WORK_HEADROOM_DENIED")


def supervise_browser_fixture(raw_assignment, *, assignment_id, reviewed_source_sha,
                              expected_assignment_sha256, worker_metadata, runtime_stage,
                              expected_manifest_sha256, runner_temp, phase=None, managed_runtime=None,
                              work_deadline_ns: int | None = None):
    """Run a single local container on the reviewed runtime and return verified role paths.

    `phase` may be the existing trusted lifecycle phase function. The caller
    owns approval, managed host qualification and any later workflow output.
    """
    notify = phase if phase is not None else lambda _: None
    notify("verify_managed_stage")
    plan = producer.plan(raw_assignment, reviewed_source_sha)
    _require(plan["profile_id"] == producer.BROWSER_PROFILE and plan["assignment_id"] == assignment_id
             and plan["assignment_sha256"] == expected_assignment_sha256, "BROWSER_HOST_ASSIGNMENT_DENIED")
    native = {key: worker_metadata.get(key, "") for key in _METADATA}
    _require(all(isinstance(value, str) for value in native.values())
             and native["GITHUB_SHA"] == reviewed_source_sha and native["GITHUB_RUN_ATTEMPT"] == "1"
             and native["RUNNER_ARCH"] == "X64" and re.fullmatch(r"[1-9][0-9]{0,19}", native["GITHUB_RUN_ID"]),
             "BROWSER_HOST_NATIVE_IDENTITY_DENIED")
    uid, gid = os.getuid(), os.getgid()
    _host_path(runner_temp)
    temp_info = runner_temp.lstat()
    _require(uid > 0 and gid > 0 and stat.S_ISDIR(temp_info.st_mode) and temp_info.st_uid == uid
             and not temp_info.st_mode & 0o022, "BROWSER_HOST_OUTPUT_SCOPE_DENIED")
    stage = runtime.verify_runtime_stage(runtime_stage, expected_manifest_sha256, reviewed_source_sha)
    if managed_runtime is not None:
        import browserparity_runtime_witness as witness

        lock, runner_image = managed_runtime
        inventory_sha = lock["inventory_sha256"]
        _require(runtime.bind_stage_manifest_to_reviewed_inventory(
            runtime_stage, inventory_sha, reviewed_source_sha,
        ) == expected_manifest_sha256, "BROWSER_HOST_MANAGED_RUNTIME_PIN_MISMATCH")
    entry = stage["fixture"] / "scripts/browserparity_worker_entry.py"
    _require(entry.is_file() and entry.resolve(strict=True) == entry, "BROWSER_HOST_ENTRY_DENIED")
    run_id = native["GITHUB_RUN_ID"]
    name = f"browserparity-managed-{run_id}-1"
    export = runner_temp / name
    # Exclusive per-run output root also refuses a second local start.
    export.mkdir(mode=0o700, exist_ok=False)
    mounts = {dest: stage[role] for role, dest in _ROLES.items()}
    mounts["/export"] = export
    request = _encode(dict(raw_assignment=raw_assignment, assignment_id=assignment_id,
                           reviewed_source_sha=reviewed_source_sha, expected_assignment_sha256=expected_assignment_sha256,
                           worker_metadata=native))
    _require(len(request) <= 8192, "BROWSER_HOST_REQUEST_TOO_LARGE")
    with tempfile.TemporaryDirectory(prefix="browserparity-docker-", dir=runner_temp) as scratch:
        engine = _Docker(scratch)
        if managed_runtime is None:
            _assert_image(engine)
            container_image = _IMAGE
        else:
            docker_version, container_image = witness.check_host_lock(
                engine, lock, image_reference=_IMAGE_REFERENCE, image_digest=_IMAGE, platform_digest=_PLATFORM_IMAGE,
            )
        user = f"{uid}:{gid}"
        notify("create_managed_worker")
        _require_worker_headroom(work_deadline_ns, _CREATE_AND_INSPECT_SECONDS + _ATTACH_TIMEOUT)
        cid = _create(engine, name, user, mounts, stage["seccomp"])
        worker_phase = "create_managed_worker"
        worker_verified = False
        try:
            created = _json(engine.run("container", "inspect", "--format", "{{json .}}", cid))
            _assert_container(created, cid, name, user, mounts, _json(stage["seccomp"].read_bytes()),
                              expected_image=container_image)
            worker_phase = "run_managed_worker"
            notify(worker_phase)
            _require_worker_headroom(work_deadline_ns, _ATTACH_TIMEOUT)
            raw_result = engine.run("container", "start", "--attach", "--interactive", cid,
                                    data=request, timeout=_ATTACH_TIMEOUT, limit=8192)
            result = _json(raw_result)
            _require(_encode(result) == raw_result, "BROWSER_HOST_WORKER_RESPONSE_INVALID")
            state = _json(engine.run("container", "inspect", "--format", "{{json .State}}", cid))
            _require(state.get("Status") == "exited" and state.get("Running") is False
                     and type(state.get("ExitCode")) is int and state["ExitCode"] == 0,
                     "BROWSER_HOST_WORKER_EXIT_UNVERIFIED")
            worker_verified = True
        finally:
            try:
                notify("retire_managed_worker")
            finally:
                _retire(engine, cid, name)
            # Successful cleanup must not become the terminal failure phase.
            if not worker_verified:
                notify(worker_phase)
    notify("verify_managed_export")
    outputs = release.release_outputs(export, result, run_id)
    if managed_runtime is None:
        return outputs
    notify("write_managed_runtime_witness")
    return witness.write_managed_receipt(
        outputs, source_sha=reviewed_source_sha, assignment_sha256=expected_assignment_sha256, run_id=run_id,
        image_digest=_IMAGE, platform_digest=_PLATFORM_IMAGE, stage_manifest_sha256=expected_manifest_sha256,
        inventory_sha256=inventory_sha, runner_image=runner_image, docker_server_version=docker_version,
        worker_result=result, uid=uid, gid=gid,
    )
