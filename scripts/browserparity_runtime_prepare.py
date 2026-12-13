"""Assemble the held BrowserParity stage from reviewed local input archives.

A protected host must authenticate the checkout and acquire the pinned public
archives before calling this module. This module has no network or launch path.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

import browserparity_runtime_stage as runtime

_LOCK = Path("requests/gha/browserparity-runtime-inputs-v1.json")
_LOCK_FIELDS = {"schema", "inventory_sha256", "fixture_paths", "debs", "wheels", "chrome", "seccomp", "oci"}
_ARCHIVE_FIELDS = {"filename", "url", "size", "sha256"}
_ARCHIVE_LIMIT = 128 * 1024**2
_EXTRACT_ROOT = "chrome-headless-shell-linux64"
_EXECUTABLE = "6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410"
_STDLIB_LINKS = {
    "43d81125d92376b1a69d53a71126a041cc9a18d8080e92dea0a2ae23be138b1e",
    "f6d16a8f86f6fcfcc42ced40ce6ded415d4841f85c0d3bb3a9fb0b7b7d3d0fa9",
}


def _require(ok, reason="BROWSER_RUNTIME_INPUT_DENIED"):
    if not ok:
        raise runtime.Denied(reason)


def _path(raw):
    parts = raw.split("/")
    _require(all(part not in {".", ".."} and runtime.COMPONENT.fullmatch(part) for part in parts)
             and len(parts) <= runtime.MAX_DEPTH)
    return PurePosixPath(*parts)


def _lock(checkout):
    with (checkout / _LOCK).open("rb") as stream:
        raw = stream.read(16385)
    _require(len(raw) <= 16384, "BROWSER_RUNTIME_LOCK_DENIED")
    try:
        lock = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise runtime.Denied("BROWSER_RUNTIME_LOCK_DENIED") from exc
    _require(type(lock) is dict and lock.keys() == _LOCK_FIELDS
             and lock["schema"] == "browserparity-runtime-inputs/v1"
             and isinstance(lock["inventory_sha256"], str) and runtime.HEX64.fullmatch(lock["inventory_sha256"])
             and type(lock["fixture_paths"]) is list and len(lock["fixture_paths"]) == 16
             and all(isinstance(path, str) for path in lock["fixture_paths"])
             and len(set(lock["fixture_paths"])) == 16
             and type(lock["debs"]) is list and len(lock["debs"]) == 4
             and type(lock["wheels"]) is list and len(lock["wheels"]) == 4
             and type(lock["seccomp"]) is dict and lock["seccomp"].keys() == {"upstream", "derived_sha256"}
             and lock["seccomp"]["derived_sha256"] == runtime.SECCOMP_SHA256,
             "BROWSER_RUNTIME_LOCK_DENIED")
    return lock


def _sealed_inputs(pool, scratch, records):
    staged = []
    for record in records:
        _require(type(record) is dict and record.keys() == _ARCHIVE_FIELDS
                 and isinstance(record["filename"], str) and runtime.COMPONENT.fullmatch(record["filename"])
                 and record["filename"] not in {".", ".."}
                 and type(record["size"]) is int and 0 < record["size"] <= _ARCHIVE_LIMIT
                 and isinstance(record["sha256"], str) and runtime.HEX64.fullmatch(record["sha256"]))
        source, copy = pool / record["filename"], scratch / record["filename"]
        before = source.lstat()
        _require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size == record["size"])
        digest = hashlib.sha256()
        with os.fdopen(os.open(source, runtime.FILE_FLAGS), "rb") as handle, copy.open("xb") as dest:
            current = os.fstat(handle.fileno())
            _require(stat.S_ISREG(current.st_mode) and current.st_nlink == 1
                     and runtime._metadata(before) == runtime._metadata(current)
                     and current.st_size == record["size"])
            remaining = record["size"]
            while remaining:
                chunk = handle.read(min(remaining, 1024**2))
                _require(chunk)
                remaining -= len(chunk)
                digest.update(chunk)
                dest.write(chunk)
            _require(not handle.read(1) and runtime._metadata(os.fstat(handle.fileno())) == runtime._metadata(current)
                     and digest.hexdigest() == record["sha256"], "BROWSER_RUNTIME_ARCHIVE_DIGEST_MISMATCH")
        copy.chmod(0o400)
        staged.append(copy)
    return staged


def _copy(source, target, mode=0o444):
    target.parent.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as read, target.open("xb") as write:
        shutil.copyfileobj(read, write, length=1024**2)
    target.chmod(mode)


def _unpack_zip(archive, target, *, chrome=False):
    with zipfile.ZipFile(archive) as package:
        members = package.infolist()
        limit = 273_378_828 if chrome else runtime.MAX_TOTAL_BYTES
        total = 0
        seen = set()
        _require((len(members) == 287 if chrome else len(members) <= runtime.MAX_ENTRIES))
        for member in members:
            relative = _path(member.filename.rstrip("/"))
            mode = member.external_attr >> 16
            is_directory = member.is_dir()
            _require(relative not in seen and not member.flag_bits & 1
                     and stat.S_IFMT(mode) in {0, stat.S_IFDIR if is_directory else stat.S_IFREG}
                     and (not chrome or relative.parts[0] == _EXTRACT_ROOT))
            seen.add(relative)
            path = target / relative
            if is_directory:
                path.mkdir(parents=True, exist_ok=True)
                continue
            total += member.file_size
            _require(member.file_size <= runtime.MAX_FILE_BYTES and total <= limit)
            path.parent.mkdir(parents=True, exist_ok=True)
            with package.open(member) as source, path.open("xb") as output:
                shutil.copyfileobj(source, output, length=1024**2)
            path.chmod(0o555 if chrome and mode & 0o111 else 0o444)
        _require(not chrome or total == limit)


def _sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _unpack_python(debs, scratch, python_stage):
    scratch.mkdir(mode=0o700)
    for deb in debs:
        subprocess.run(("/usr/bin/dpkg-deb", "-x", str(deb), str(scratch)),
                       env={"PATH": "/usr/bin:/bin"}, check=True, timeout=30,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    source = scratch / "usr/lib/python3.12"
    for member in sorted(source.rglob("*")):
        target = python_stage / "lib/python3.12" / member.relative_to(source)
        if member.is_symlink():
            link = member.readlink()
            resolved = (scratch / link.relative_to("/") if link.is_absolute() else member.parent / link).resolve(strict=True)
            _require(resolved.is_relative_to(scratch) and resolved.is_file()
                     and (resolved.is_relative_to(source) or _sha(resolved) in _STDLIB_LINKS))
            _copy(resolved, target)
        elif member.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            _require(member.is_file())
            _copy(member, target, 0o555 if member.stat().st_mode & 0o111 else 0o444)
    executable = scratch / "usr/bin/python3.12"
    _require(_sha(executable) == _EXECUTABLE)
    _copy(executable, python_stage / "python", 0o555)


def _write_seccomp(upstream, path):
    with upstream.open("rb") as handle:
        doc = json.load(handle)
    rules = [rule for rule in doc["syscalls"] if "chroot" in rule["names"]]
    _require(doc["defaultAction"] == "SCMP_ACT_ERRNO" and len(rules) == 1
             and rules[0].get("includes", {}).get("caps") == ["CAP_SYS_CHROOT"])
    doc["syscalls"].append({
        "names": ["chroot"],
        "action": "SCMP_ACT_ALLOW",
        "comment": "Chromium sandbox. Kernel still enforces the calling user namespace capability.",
    })
    # The reviewed policy digest was measured from the original CRLF bytes.
    payload = (json.dumps(doc, indent=2) + "\n").replace("\n", "\r\n").encode("utf-8")
    _require(hashlib.sha256(payload).hexdigest() == runtime.SECCOMP_SHA256)
    with path.open("xb") as handle:
        handle.write(payload)
    path.chmod(0o444)


def prepare_locked_runtime(checkout: Path, inputs: Path, stage: Path, reviewed_source_sha: str, *, phase=None) -> str:
    """Create one owned stage and return its seal after checking the reviewed lock."""
    notify = phase if phase is not None else lambda _: None
    notify("verify_managed_runtime_inputs")
    runtime._check_source(reviewed_source_sha)
    _require(sys.platform == "linux" and os.getuid() > 0)
    for directory in (checkout, inputs, stage.parent):
        _require(directory.is_absolute() and directory.resolve(strict=True) == directory and directory.is_dir())
    parent_info = stage.parent.lstat()
    _require(parent_info.st_uid == os.getuid() and stat.S_IMODE(parent_info.st_mode) == 0o700)
    lock = _lock(checkout)
    with tempfile.TemporaryDirectory(prefix="browser-runtime-inputs-", dir=stage.parent) as temp:
        scratch = Path(temp)
        debs = _sealed_inputs(inputs, scratch, lock["debs"])
        wheels = _sealed_inputs(inputs, scratch, lock["wheels"])
        chrome, seccomp = _sealed_inputs(inputs, scratch, [lock["chrome"], lock["seccomp"]["upstream"]])
        notify("assemble_managed_runtime")
        stage.mkdir(mode=0o700)
        for name in lock["fixture_paths"]:
            relative = _path(name)
            source = checkout / relative
            _require(source.resolve(strict=True) == source and source.is_file())
            _copy(source, stage / "fixture" / relative)
        _unpack_python(debs, scratch / "deb-extract", stage / "python")
        for wheel in wheels:
            _unpack_zip(wheel, stage / "wheels")
        (stage / "wheels/playwright/driver/node").chmod(0o555)
        _unpack_zip(chrome, stage / "browser/chromium_headless_shell-1234", chrome=True)
        _write_seccomp(seccomp, stage / "seccomp.json")
        for item in stage.rglob("*"):
            if item.is_dir():
                item.chmod(0o555)
        notify("verify_normalized_runtime")
        manifest = runtime.build_runtime_stage_manifest(stage, reviewed_source_sha)
        seal = stage / runtime.MANIFEST_NAME
        with seal.open("xb") as handle:
            handle.write(manifest)
        seal.chmod(0o400)
        return runtime.bind_stage_manifest_to_reviewed_inventory(stage, lock["inventory_sha256"], reviewed_source_sha)
