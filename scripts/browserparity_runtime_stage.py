"""Verify the complete, pre-staged BrowserParity runtime before launch.

The host supervisor owns the stage and must hold it unchanged until it binds
the verified paths as read-only worker mounts. The separately reviewed digest
is the authority for the staged bytes. This module never acquires packages.
"""

from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

from gha_assignment_contract import Denied


MANIFEST_NAME = "stage-manifest.json"
SCHEMA = "browserparity-runtime-stage-v1"
SECCOMP_SHA256 = "cca88883e15cc7afe0f36cc824a8472f02d72a2a45542de595910f669129f20f"
ROLES = {"fixture": "fixture", "wheels": "wheels", "python": "python", "browser": "browser", "seccomp": "seccomp.json"}
REQUIRED_LAYOUT = {
    **{part: "directory" for part in ("fixture", "wheels", "python", "browser", "python/lib/python3.12")},
    "python/python": "executable",
    "wheels/playwright/driver/node": "executable",
    "browser/chromium_headless_shell-1234/chrome-headless-shell-linux64/chrome-headless-shell": "executable",
    ROLES["seccomp"]: "file",
}
MAX_ENTRIES = 8192
MAX_FILE_BYTES = 256 * 1024 * 1024
MAX_TOTAL_BYTES = 768 * 1024 * 1024
MAX_MANIFEST_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 20
COMPONENT = re.compile(r"[A-Za-z0-9._+-]{1,128}")
HEX40 = re.compile(r"[0-9a-f]{40}")
HEX64 = re.compile(r"[0-9a-f]{64}")
DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
FILE_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)


def _require(condition, code="BROWSER_RUNTIME_STAGE_DENIED"):
    if not condition:
        raise Denied(code)


def _metadata(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _mount_id(fd):
    # Device/inode comparison alone misses a bind mount on the same filesystem.
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        for line in info:
            if line.startswith("mnt_id:"):
                return int(line.partition(":")[2])
    raise Denied("BROWSER_RUNTIME_STAGE_DENIED")


@contextmanager
def _open_directory(path, *, parent=None):
    fd = os.open(path, DIR_FLAGS, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def _read_file(parent, name, before, mount, limit, read):
    _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 <= before.st_size <= limit)
    with os.fdopen(os.open(name, FILE_FLAGS, dir_fd=parent), "rb") as handle:
        fd = handle.fileno()
        _require(_metadata(os.fstat(fd)) == _metadata(before) and _mount_id(fd) == mount)
        result = read(handle)
        _require(handle.tell() == before.st_size and _metadata(os.fstat(fd)) == _metadata(before))
    _require(_metadata(os.stat(name, dir_fd=parent, follow_symlinks=False)) == _metadata(before))
    return result


def _digest(handle, size):
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = handle.read(min(remaining, 1024 * 1024))
        _require(chunk)
        digest.update(chunk)
        remaining -= len(chunk)
    _require(not handle.read(1))
    return digest.hexdigest()


def _tree(root, mount, owner, names):
    entries = {}
    total = 0

    def scan(parent, name, path):
        nonlocal total
        _require(len(entries) < MAX_ENTRIES and path.count("/") < MAX_DEPTH and COMPONENT.fullmatch(name))
        entry = os.stat(name, dir_fd=parent, follow_symlinks=False)
        mode = stat.S_IMODE(entry.st_mode)
        _require(entry.st_uid == owner)
        if stat.S_ISDIR(entry.st_mode):
            _require(mode == 0o555)
            entries[path] = {"path": path, "type": "directory", "mode": mode}
            with _open_directory(name, parent=parent) as fd:
                _require(_metadata(os.fstat(fd)) == _metadata(entry) and _mount_id(fd) == mount)
                with os.scandir(fd) as children:
                    for child in children:
                        scan(fd, child.name, f"{path}/{child.name}")
                _require(_metadata(os.fstat(fd)) == _metadata(entry))
            _require(_metadata(os.stat(name, dir_fd=parent, follow_symlinks=False)) == _metadata(entry))
        else:
            _require(mode in {0o444, 0o555})
            total += entry.st_size
            _require(total <= MAX_TOTAL_BYTES)
            digest = _read_file(parent, name, entry, mount, MAX_FILE_BYTES,
                                lambda handle: _digest(handle, entry.st_size))
            entries[path] = {"path": path, "type": "file", "mode": mode, "size": entry.st_size, "sha256": digest}

    for name in names:
        scan(root, name, name)
    return entries


def _validate_layout(entries):
    for path, kind in REQUIRED_LAYOUT.items():
        item = entries.get(path)
        _require(item is not None)
        if kind == "executable":
            _require(item["type"] == "file" and item["mode"] == 0o555 and item["size"] > 0)
        else:
            _require(item["type"] == kind)
    policy = entries[ROLES["seccomp"]]
    _require(policy["mode"] == 0o444 and policy["sha256"] == SECCOMP_SHA256, "BROWSER_RUNTIME_STAGE_SECCOMP_MISMATCH")


@contextmanager
def _open_stage(stage, *, has_manifest):
    _require(sys.platform == "linux" and isinstance(stage, Path) and stage.is_absolute())
    owner = os.getuid()
    names = set(ROLES.values())
    expected_names = names | {MANIFEST_NAME} if has_manifest else names
    try:
        _require(stage.resolve(strict=True) == stage)
        with _open_directory(stage.parent) as parent, _open_directory(stage.name, parent=parent) as root:
            original = os.fstat(root)
            _require(original.st_uid == owner and stat.S_IMODE(original.st_mode) == 0o700)
            mount = _mount_id(root)
            _require(_mount_id(parent) == mount)
            with os.scandir(root) as children:
                observed = set()
                for child in children:
                    _require(child.name in expected_names)
                    observed.add(child.name)
            _require(observed == expected_names)
            yield root, mount, owner
            _require(_metadata(os.fstat(root)) == _metadata(original) and stage.resolve(strict=True) == stage
                     and _metadata(stage.lstat()) == _metadata(original))
    except (OSError, RuntimeError) as exc:
        raise Denied("BROWSER_RUNTIME_STAGE_DENIED") from exc


def _read_stage_manifest(root, mount, owner):
    info = os.stat(MANIFEST_NAME, dir_fd=root, follow_symlinks=False)
    _require(info.st_uid == owner and stat.S_IMODE(info.st_mode) == 0o400)
    return _read_file(root, MANIFEST_NAME, info, mount, MAX_MANIFEST_BYTES,
                      lambda handle: handle.read(MAX_MANIFEST_BYTES + 1))


def _canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _check_source(reviewed_source_sha):
    _require(isinstance(reviewed_source_sha, str) and HEX40.fullmatch(reviewed_source_sha),
             "BROWSER_RUNTIME_STAGE_SOURCE_DENIED")


def _measure(stage, reviewed_source_sha, expected_digest):
    _check_source(reviewed_source_sha)
    supplied = None
    with _open_stage(stage, has_manifest=expected_digest is not None) as (root, mount, owner):
        if expected_digest is not None:
            supplied = _read_stage_manifest(root, mount, owner)
            _require(hashlib.sha256(supplied).hexdigest() == expected_digest, "BROWSER_RUNTIME_STAGE_MANIFEST_MISMATCH")
        entries = _tree(root, mount, owner, ROLES.values())
        _validate_layout(entries)

    body = {"schema": SCHEMA, "reviewed_source_sha": reviewed_source_sha,
            "entries": [entries[path] for path in sorted(entries)]}
    measured = _canonical_json(body) + b"\n"
    _require(len(measured) <= MAX_MANIFEST_BYTES)
    if supplied is not None:
        # Exact byte equality enforces the closed schema, order and canonical encoding.
        _require(measured == supplied, "BROWSER_RUNTIME_STAGE_MANIFEST_MISMATCH")
    return measured


def build_runtime_stage_manifest(stage: Path, reviewed_source_sha: str) -> bytes:
    """Measure a prepared read-only tree with no manifest for offline review."""
    return _measure(stage, reviewed_source_sha, None)


def verify_runtime_stage(stage: Path, expected_manifest_sha256: str, reviewed_source_sha: str) -> dict:
    """Return the five verified, canonical paths to the host supervisor."""
    _require(isinstance(expected_manifest_sha256, str) and HEX64.fullmatch(expected_manifest_sha256),
             "BROWSER_RUNTIME_STAGE_MANIFEST_MISMATCH")
    _measure(stage, reviewed_source_sha, expected_manifest_sha256)
    return {role: stage / path for role, path in ROLES.items()}


def _check_manifest_inventory(rows):
    _require(type(rows) is list and 0 < len(rows) <= MAX_ENTRIES)
    entries = {}
    total = 0
    previous = ""
    fields = {"path", "type", "mode"}
    for row in rows:
        _require(type(row) is dict and fields <= row.keys())
        path, kind, mode = row["path"], row["type"], row["mode"]
        _require(type(path) is str and previous < path and type(mode) is int)
        parts = path.split("/")
        _require(len(parts) <= MAX_DEPTH and parts[0] in ROLES.values()
                 and all(part not in {".", ".."} and COMPONENT.fullmatch(part) for part in parts))
        parent = path.rpartition("/")[0]
        _require(not parent or entries.get(parent, {}).get("type") == "directory")
        if kind == "directory":
            _require(row.keys() == fields and mode == 0o555)
        else:
            _require(kind == "file" and row.keys() == fields | {"size", "sha256"} and mode in {0o444, 0o555})
            size, digest = row["size"], row["sha256"]
            _require(type(size) is int and 0 <= size <= MAX_FILE_BYTES and type(digest) is str and HEX64.fullmatch(digest))
            total += size
            _require(total <= MAX_TOTAL_BYTES)
        entries[path] = row
        previous = path
    _validate_layout(entries)


def bind_stage_manifest_to_reviewed_inventory(stage: Path, expected_inventory_sha256: str,
                                              reviewed_source_sha: str) -> str:
    """Authenticate the sealed manifest against an independently reviewed inventory.

    The inventory pin is SHA-256 of the compact canonical JSON entries array
    without a trailing newline. The caller must pass the returned full digest
    to verify_runtime_stage before using any payload path.
    """
    _check_source(reviewed_source_sha)
    _require(isinstance(expected_inventory_sha256, str) and HEX64.fullmatch(expected_inventory_sha256),
             "BROWSER_RUNTIME_STAGE_INVENTORY_MISMATCH")
    with _open_stage(stage, has_manifest=True) as (root, mount, owner):
        supplied = _read_stage_manifest(root, mount, owner)

    try:
        body = json.loads(supplied.decode("ascii"))
    except (ValueError, RecursionError) as exc:
        raise Denied("BROWSER_RUNTIME_STAGE_MANIFEST_MISMATCH") from exc
    _require(type(body) is dict and body.keys() == {"schema", "reviewed_source_sha", "entries"}
             and body["schema"] == SCHEMA and body["reviewed_source_sha"] == reviewed_source_sha,
             "BROWSER_RUNTIME_STAGE_MANIFEST_MISMATCH")
    _check_manifest_inventory(body["entries"])
    _require(_canonical_json(body) + b"\n" == supplied, "BROWSER_RUNTIME_STAGE_MANIFEST_MISMATCH")

    inventory = _canonical_json(body["entries"])
    _require(hashlib.sha256(inventory).hexdigest() == expected_inventory_sha256, "BROWSER_RUNTIME_STAGE_INVENTORY_MISMATCH")
    return hashlib.sha256(supplied).hexdigest()
