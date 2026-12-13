"""Acquire the held BrowserParity public archives before any worker is created."""

from __future__ import annotations

import ctypes
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

import browserparity_runtime_stage as runtime


_LOCK_FIELDS = {"schema", "inventory_sha256", "fixture_paths", "debs", "wheels", "chrome", "seccomp", "oci"}
_FIELDS = {"filename", "url", "size", "sha256"}
_DEB = re.compile(r"(?:libpython3\.12-(?:minimal|stdlib)|libpython3\.12t64|python3\.12-minimal)_3\.12\.3-1ubuntu0\.18_amd64\.deb")
_UBUNTU = "https://snapshot.ubuntu.com/ubuntu/20261213T000000Z/pool/main/p/python3.12/"
_PYPI = "https://files.pythonhosted.org/packages/"
_WHEEL_PATHS = {
    "greenlet-3.5.4-cp312-cp312-manylinux_2_24_x86_64.manylinux_2_28_x86_64.whl":
        "50/6d/0b14bb9db2989f32cd9fe7f76afedea01ee8bee3f87c07e69f24adfe7e63/",
    "playwright-1.62.0-py3-none-manylinux1_x86_64.whl":
        "43/6b/b24aebc2b04bffcb342bccf96e287c78b363e1615bed5cea97500cc0393a/",
    "pyee-13.0.1-py3-none-any.whl":
        "a0/c4/b4d4827c93ef43c01f599ef31453ccc1c132b353284fc6c87d535c233129/",
    "typing_extensions-4.16.0-py3-none-any.whl":
        "49/d3/b8441a820a491ddfc024b0b0cf0393375b75ea13866d9c66727e54c2fc80/",
}
_CHROME = "chrome-headless-shell-151.0.7922.34-gen1784092784777971.zip"
_CHROME_URL = ("https://storage.googleapis.com/chrome-for-testing-public/151.0.7922.34/linux64/"
               "chrome-headless-shell-linux64.zip?generation=1784092784777971")
_POLICY = "playwright-1.62-seccomp.json"
_POLICY_URL = ("https://raw.githubusercontent.com/microsoft/playwright/e3950d9c140d007bd52853b45813c6274b24e36f/"
               "utils/docker/seccomp_profile.json")
_MAX_FILE = 128 * 1024**2
_MAX_TOTAL = 192 * 1024**2
_MAX_REQUEST = 8192
_TIMEOUT = 100
_IO_TIMEOUT = 12
_CHUNK = 1024**2
_BOOTSTRAP = ("import pathlib,runpy,sys; source=sys.argv.pop(1); "
              "sys.path.insert(0,str(pathlib.Path(source).parent));runpy.run_path(source,run_name='__main__')")
_DENIED_INPUT = "BROWSER_RUNTIME_ACQUIRE_INPUT_DENIED"
_DENIED_DESTINATION = "BROWSER_RUNTIME_ACQUIRE_DESTINATION_DENIED"
_DENIED_RESPONSE = "BROWSER_RUNTIME_ACQUIRE_RESPONSE_DENIED"
_DENIED_BYTES = "BROWSER_RUNTIME_ACQUIRE_BYTES_DENIED"
_TRANSPORT_FAILED = "BROWSER_RUNTIME_ACQUIRE_TRANSPORT_FAILED"
_CHILD_CODES = {_DENIED_INPUT: 10, _DENIED_DESTINATION: 11, _DENIED_RESPONSE: 12, _DENIED_BYTES: 13, _TRANSPORT_FAILED: 14}


def _require(ok, reason):
    if not ok:
        raise runtime.Denied(reason)


def _validate_records(records):
    _require(type(records) is list and len(records) == 10, _DENIED_INPUT)
    for row in records:
        _require(type(row) is dict and row.keys() == _FIELDS
                 and type(row["filename"]) is str and type(row["url"]) is str and len(row["url"]) <= 256
                 and type(row["size"]) is int and 0 < row["size"] <= _MAX_FILE
                 and type(row["sha256"]) is str and runtime.HEX64.fullmatch(row["sha256"]), _DENIED_INPUT)

    _require(len({row["filename"] for row in records}) == 10
             and sum(row["size"] for row in records) <= _MAX_TOTAL, _DENIED_INPUT)
    for row in records[:4]:
        name = row["filename"]
        _require(_DEB.fullmatch(name) and row["url"] == _UBUNTU + name, _DENIED_INPUT)
    _require({row["filename"] for row in records[4:8]} == _WHEEL_PATHS.keys(), _DENIED_INPUT)
    for row in records[4:8]:
        name = row["filename"]
        _require(row["url"] == _PYPI + _WHEEL_PATHS[name] + name, _DENIED_INPUT)
    _require((records[8]["filename"], records[8]["url"]) == (_CHROME, _CHROME_URL)
             and (records[9]["filename"], records[9]["url"]) == (_POLICY, _POLICY_URL), _DENIED_INPUT)


def _records(lock):
    _require(type(lock) is dict and lock.keys() == _LOCK_FIELDS
             and lock["schema"] == "browserparity-runtime-inputs/v1"
             and type(lock["debs"]) is list and len(lock["debs"]) == 4
             and type(lock["wheels"]) is list and len(lock["wheels"]) == 4
             and type(lock["seccomp"]) is dict and lock["seccomp"].keys() == {"upstream", "derived_sha256"}
             and lock["seccomp"]["derived_sha256"] == runtime.SECCOMP_SHA256, _DENIED_INPUT)
    rows = [*lock["debs"], *lock["wheels"], lock["chrome"], lock["seccomp"]["upstream"]]
    _validate_records(rows)
    return [dict(row) for row in rows]


def _private_directory(info):
    return stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700


def _download(row, stage, context):
    url = urlsplit(row["url"])
    target = url.path if not url.query else f"{url.path}?{url.query}"
    connection = http.client.HTTPSConnection(url.hostname, port=443, context=context, timeout=_IO_TIMEOUT)
    try:
        connection.request("GET", target, headers={"Accept-Encoding": "identity", "Connection": "close"})
        with connection.getresponse() as response:
            headers = response.headers
            _require(response.status == 200 and headers.get_all("Content-Length") == [str(row["size"])]
                     and headers.get_all("Content-Encoding", []) in ([], ["identity"])
                     and not headers.get_all("Transfer-Encoding") and not headers.get_all("Content-Range"), _DENIED_RESPONSE)
            checksum = hashlib.sha256()
            remaining = row["size"]
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(stage / row["filename"], flags, 0o400), "wb") as handle:
                while remaining:
                    chunk_size = min(remaining, _CHUNK)
                    chunk = response.read(chunk_size)
                    _require(0 < len(chunk) <= chunk_size, _DENIED_BYTES)
                    checksum.update(chunk)
                    handle.write(chunk)
                    remaining -= len(chunk)
                _require(not response.read(1) and checksum.hexdigest() == row["sha256"], _DENIED_BYTES)
                os.fchmod(handle.fileno(), 0o400)
    finally:
        connection.close()


def _download_records(records, stage):
    _validate_records(records)
    _require(sys.platform == "linux" and stage.is_absolute() and stage.resolve(strict=True) == stage
             and _private_directory(stage.lstat()) and _private_directory(stage.parent.lstat())
             and not any(stage.iterdir()), _DENIED_DESTINATION)
    # Explicit Ubuntu CA store and direct HTTPS avoid ambient key logging, proxy,
    # cookie and authentication configuration. http.client never follows redirects.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile="/etc/ssl/certs/ca-certificates.crt")
    for row in records:
        _download(row, stage, context)


def _child():
    try:
        _require(len(sys.argv) == 2, _DENIED_INPUT)
        request = sys.stdin.buffer.read(_MAX_REQUEST + 1)
        _require(len(request) <= _MAX_REQUEST, _DENIED_INPUT)
        try:
            records = json.loads(request)
        except (ValueError, RecursionError):
            return _CHILD_CODES[_DENIED_INPUT]
        _download_records(records, Path(sys.argv[1]))
        return 0
    except runtime.Denied as exc:
        return _CHILD_CODES.get(str(exc), 1)
    except (OSError, http.client.HTTPException):
        return _CHILD_CODES[_TRANSPORT_FAILED]


def _transfer(records, stage):
    request = json.dumps(records, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    _require(len(request) <= _MAX_REQUEST, _DENIED_INPUT)
    try:
        child = subprocess.run((sys.executable, "-I", "-B", "-c", _BOOTSTRAP, str(Path(__file__).resolve()), str(stage)),
                               input=request, timeout=_TIMEOUT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, cwd=stage.parent)
    except subprocess.TimeoutExpired as exc:
        # run() kills and waits for the child, including a stalled resolver or header read.
        raise runtime.Denied("BROWSER_RUNTIME_ACQUIRE_TIMEOUT") from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise runtime.Denied(_TRANSPORT_FAILED) from exc
    for reason, status in _CHILD_CODES.items():
        if child.returncode == status:
            raise runtime.Denied(reason)
    _require(child.returncode == 0, _TRANSPORT_FAILED)


def _publish(parent_fd, source, destination):
    # Linux renameat2 with RENAME_NOREPLACE publishes the directory atomically
    # and refuses a destination created between the absence check and transfer.
    rename = ctypes.CDLL(None, use_errno=True).renameat2
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    _require(rename(parent_fd, os.fsencode(source), parent_fd, os.fsencode(destination), 1) == 0, _DENIED_DESTINATION)


def _require_absent(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise runtime.Denied(_DENIED_DESTINATION)


def acquire_locked_inputs(lock: dict, destination: Path, *, phase=None) -> None:
    """Publish the complete pinned input pool once under a new private path."""
    if phase is not None:
        phase("acquire_runtime_inputs")
    records = _records(lock)
    _require(sys.platform == "linux" and isinstance(destination, Path) and destination.is_absolute()
             and destination.name not in {".", ".."} and runtime.COMPONENT.fullmatch(destination.name), _DENIED_DESTINATION)
    parent = destination.parent
    try:
        _require(parent.resolve(strict=True) == parent, _DENIED_DESTINATION)
        with runtime._open_directory(parent) as fd:
            before = os.fstat(fd)
            _require(_private_directory(before), _DENIED_DESTINATION)
            _require_absent(fd, destination.name)
            stage = Path(tempfile.mkdtemp(prefix=".browserparity-acquire-", dir=parent))
            published = False
            try:
                _transfer(records, stage)
                after = parent.lstat()
                _require(parent.resolve(strict=True) == parent and _private_directory(after)
                         and (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino), _DENIED_DESTINATION)
                _require(_private_directory(stage.lstat()) and {path.name for path in stage.iterdir()}
                         == {row["filename"] for row in records}, _DENIED_DESTINATION)
                for row in records:
                    info = (stage / row["filename"]).lstat()
                    _require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                             and stat.S_IMODE(info.st_mode) == 0o400 and info.st_size == row["size"], _DENIED_DESTINATION)
                _publish(fd, stage.relative_to(parent), destination.name)
                published = True
            finally:
                if not published:
                    shutil.rmtree(stage)
    except (AttributeError, OSError, RuntimeError) as exc:
        raise runtime.Denied(_DENIED_DESTINATION) from exc


if __name__ == "__main__":
    sys.exit(_child())
