"""Materialize reviewed public source before importing any checkout Python."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import sys
import time


_SNAPSHOT_PATHS = (
    ".github/workflows/gha-typed-public-cpu.yml",
    "requests/gha/browserparity-chromium-fixture-v1.json",
    "requests/gha/browserparity-runtime-inputs-v1.json",
    "requirements-browser.txt",
    "scripts/browserparity_artifact_export.py",
    "scripts/browserparity_host_supervisor.py",
    "scripts/browserparity_hosted_bootstrap.py",
    "scripts/browserparity_managed_launch.py",
    "scripts/browserparity_release_outputs.py",
    "scripts/browserparity_runtime_acquire.py",
    "scripts/browserparity_runtime_prepare.py",
    "scripts/browserparity_runtime_stage.py",
    "scripts/browserparity_runtime_witness.py",
    "scripts/browserparity_source_snapshot.py",
    "scripts/browserparity_worker_entry.py",
    "scripts/browserparity_workflow_stage.py",
    "scripts/capture_candidate.py",
    "scripts/foundry_directory_custody_profile.py",
    "scripts/gha_assignment_contract.py",
    "scripts/gha_assignment_execute.py",
    "scripts/gha_workload_request.py",
    "scripts/lifecycle_events.py",
    "scripts/paired_fixture.py",
    "scripts/toolbelt_timeline_profile.py",
    "scripts/verify_browserparity_archive.py",
    "scripts/verify_browserparity_stream.py",
    "scripts/verify_gha_assignment_receipt.py",
    "scripts/verify_gha_typed_receipt.py",
)
_OID = re.compile(r"[0-9a-f]{40}")
_LIMIT_OBJECT = 1024**2
_LIMIT_FILES = 2 * 1024**2
_LIMIT_GIT_ENTRIES = 65536
_TIMEOUT = 8
_GIT_ENV = {
    "PATH": "/usr/bin:/bin",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_NO_LAZY_FETCH": "1",
    "GIT_NO_REPLACE_OBJECTS": "1",
    "GIT_OPTIONAL_LOCKS": "0",
    "GIT_ALLOW_PROTOCOL": "",
    "GIT_TERMINAL_PROMPT": "0",
}


class SnapshotDenied(ValueError):
    """The checkout cannot supply the exact held import snapshot."""


def _require(condition, code):
    if not condition:
        raise SnapshotDenied(code)


def _git(git_dir, *args, limit):
    deadline = time.monotonic() + _TIMEOUT
    argv = ("/usr/bin/git", "--no-replace-objects", f"--git-dir={git_dir}",
            "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args)
    code = "BROWSER_SOURCE_GIT_READ_DENIED"
    with subprocess.Popen(argv, cwd="/", env=_GIT_ENV, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                data = bytearray()
                while True:
                    remaining = deadline - time.monotonic()
                    _require(remaining > 0 and selector.select(remaining), code)
                    chunk = os.read(process.stdout.fileno(), min(65536, limit + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                    _require(len(data) <= limit, code)
            _require(process.wait(timeout=max(0, deadline - time.monotonic())) == 0, code)
            return bytes(data)
        finally:
            if process.poll() is None:
                process.kill()


def _git_directory(workspace, owner):
    code = "BROWSER_SOURCE_GIT_LAYOUT_DENIED"
    _require(workspace.is_absolute() and workspace.resolve(strict=True) == workspace and workspace.is_dir(), code)
    workspace_info = workspace.lstat()
    _require(workspace_info.st_uid == owner and not workspace_info.st_mode & 0o022, code)
    git_dir = workspace / ".git"
    root = git_dir.lstat()
    _require(stat.S_ISDIR(root.st_mode), code)
    pending = [git_dir]
    seen = 0
    while pending:
        path = pending.pop()
        info = path.lstat()
        _require(info.st_uid == owner and info.st_dev == root.st_dev and not info.st_mode & 0o022, code)
        if stat.S_ISDIR(info.st_mode):
            with os.scandir(path) as children:
                for child in children:
                    seen += 1
                    _require(seen <= _LIMIT_GIT_ENTRIES, code)
                    pending.append(Path(child.path))
        else:
            _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, code)
    _require(not any((git_dir / path).exists() for path in (
        "commondir", "objects/info/alternates", "objects/info/http-alternates",
    )), code)
    _require(_git(git_dir, "for-each-ref", "--format=%(refname)", "refs/replace", limit=1024) == b"", code)
    return git_dir


def _object(git_dir, kind, oid):
    code = "BROWSER_SOURCE_OBJECT_IDENTITY_DENIED"
    _require(_OID.fullmatch(oid), code)
    data = _git(git_dir, "cat-file", kind, oid, limit=_LIMIT_OBJECT)
    git_hash = hashlib.sha1(f"{kind} {len(data)}\0".encode("ascii"), usedforsecurity=False)
    git_hash.update(data)
    _require(git_hash.hexdigest() == oid, code)
    return data


def _tree(data):
    code = "BROWSER_SOURCE_TREE_DENIED"
    cursor = 0
    entries = {}
    while cursor < len(data):
        end = data.find(b"\0", cursor)
        _require(end > cursor and end + 21 <= len(data), code)
        mode, sep, name = data[cursor:end].partition(b" ")
        _require(sep and name not in {b"", b".", b".."} and b"/" not in name and name not in entries, code)
        entries[name] = (mode, data[end + 1:end + 21].hex())
        cursor = end + 21
    return entries


def _source_files(git_dir, reviewed_source_sha):
    _require(_git(git_dir, "rev-parse", "--verify", "HEAD", limit=41) == (reviewed_source_sha + "\n").encode("ascii"),
             "BROWSER_SOURCE_HEAD_DENIED")
    commit = _object(git_dir, "commit", reviewed_source_sha)
    tree_line, _, _ = commit.partition(b"\n")
    _require(re.fullmatch(rb"tree [0-9a-f]{40}", tree_line), "BROWSER_SOURCE_TREE_DENIED")
    root_tree = tree_line[5:].decode("ascii")
    trees = {}
    files = {}
    total = 0
    for path in _SNAPSHOT_PATHS:
        parts = path.encode("ascii").split(b"/")
        here = root_tree
        for index, part in enumerate(parts):
            if here not in trees:
                trees[here] = _tree(_object(git_dir, "tree", here))
            mode, oid = trees[here].get(part, (None, None))
            expected = b"100644" if index == len(parts) - 1 else b"40000"
            _require(mode == expected, "BROWSER_SOURCE_PATH_DENIED")
            here = oid
        data = _object(git_dir, "blob", here)
        total += len(data)
        _require(total <= _LIMIT_FILES, "BROWSER_SOURCE_SIZE_DENIED")
        files[path] = data
    return files


def materialize_reviewed_source(workspace: Path, destination: Path, reviewed_source_sha: str) -> None:
    """Copy the exact approved Git files to a new owner-only snapshot.

    The protected caller owns the workspace, its Git store and the private
    destination parent throughout. Import from the snapshot only on success.
    """
    _require(sys.platform == "linux" and os.getuid() > 0 and isinstance(reviewed_source_sha, str)
             and _OID.fullmatch(reviewed_source_sha), "BROWSER_SOURCE_IDENTITY_DENIED")
    _require(isinstance(workspace, Path) and isinstance(destination, Path), "BROWSER_SOURCE_PATH_DENIED")
    try:
        owner = os.getuid()
        parent = destination.parent
        parent_info = parent.lstat()
        _require(destination.is_absolute() and parent.resolve(strict=True) == parent
                 and destination != workspace and not destination.is_relative_to(workspace)
                 and stat.S_ISDIR(parent_info.st_mode) and parent_info.st_uid == owner
                 and stat.S_IMODE(parent_info.st_mode) == 0o700 and not os.path.lexists(destination),
                 "BROWSER_SOURCE_DESTINATION_DENIED")
        git_dir = _git_directory(workspace, owner)
        files = _source_files(git_dir, reviewed_source_sha)
        destination.mkdir(mode=0o700)
        directories = {destination}
        for path, data in files.items():
            target = destination / path
            target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            directories.update(p for p in target.parents if p.is_relative_to(destination))
            with target.open("xb") as handle:
                handle.write(data)
            target.chmod(0o400)
        for directory in sorted(directories, key=lambda path: len(path.parts), reverse=True):
            directory.chmod(0o500)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        raise SnapshotDenied("BROWSER_SOURCE_SNAPSHOT_UNAVAILABLE") from exc
