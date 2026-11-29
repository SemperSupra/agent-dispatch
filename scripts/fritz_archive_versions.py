#!/usr/bin/env python3
"""Observe and privately materialize exact historical 7590 releases.

Public CI may use ONLY 'observe' with metadata receipts. 'acquire' is for
a separately authorized private machine, never for public hosted runners.
The archive is not an authoritative vendor source.
"""
from __future__ import annotations
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import urllib.request
import urllib.error

BASE = "https://avm.ottertel.de/fritzbox/fritzbox-7590/deutschland/fritz.os/"
VERSIONS = ("07.57", "07.59", "08.00", "08.02", "08.03", "08.20", "08.25")
MAX_BYTES = 96 * 1024 * 1024
PIN_825 = (42393600, "267ef427337d2141736ad6ed5d9389722a6a1234dd590bb7d4ebf11a00616c0d")
SCHEMA = "fritz.archive.inventory/1"

class Refused(RuntimeError):
    pass

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Refused("REDIRECT_REFUSED")

def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()

def name(version):
    if version not in VERSIONS:
        raise Refused("VERSION_NOT_ALLOWLISTED")
    return "FRITZ.Box_7590-" + version + ".image"

def measure(stream, sink=None, limit=MAX_BYTES):
    n = 0
    digest = hashlib.sha256()
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        n += len(chunk)
        if n > limit:
            raise Refused("SIZE_LIMIT")
        digest.update(chunk)
        if sink is not None:
            sink.write(chunk)
    return n, digest.hexdigest()

def fetch(version, sink=None, opener=None, limit=MAX_BYTES):
    url = BASE + name(version)
    if opener is None:
        opener = urllib.request.build_opener(NoRedirect()).open
    req = urllib.request.Request(url, headers={"User-Agent": "ArchiveIdentity/1",
                                              "Accept-Encoding": "identity"})
    with opener(req, timeout=45) as response:
        if response.status != 200 or response.geturl() != url:
            raise Refused("HTTP_OR_REDIRECT")
        length = response.headers.get("Content-Length")
        if length is not None and (not length.isdecimal() or not 0 < int(length) <= limit):
            raise Refused("LENGTH_HEADER")
        n, sha = measure(response, sink, limit)
        if n < 1024 * 1024 or (length is not None and n != int(length)):
            raise Refused("INVALID_LENGTH")
        if version == "08.25" and (n, sha) != PIN_825:
            raise Refused("ORIGINAL_PIN_MISMATCH")
        return n, sha

def classify(exc):
    if isinstance(exc, Refused):
        return str(exc)
    if isinstance(exc, urllib.error.HTTPError):
        return "HTTP_" + str(exc.code)
    if isinstance(exc, (urllib.error.URLError, TimeoutError)):
        return "TRANSPORT_ERROR"
    if isinstance(exc, subprocess.TimeoutExpired):
        return "DRIVE_TIMEOUT"
    return "LOCAL_OR_TRANSPORT_ERROR"

def observe(versions):
    rows = []
    for version in versions:
        row = {"version": version, "filename": name(version), "observed_at": now()}
        try:
            n, sha = fetch(version)
            row.update(status="OBSERVED_CANDIDATE_BYTES", bytes=n, sha256=sha)
        except (Refused, OSError, urllib.error.URLError) as e:
            row["status"] = classify(e)
        rows.append(row)
    return {"schema": SCHEMA, "source": BASE, "source_class": "THIRD_PARTY_ARCHIVE_CANDIDATE",
            "vendor_provenance": "NOT_ESTABLISHED", "product_admission": False,
            "payload_retained": False, "versions": rows}

def pins(inventory):
    if (inventory.get("schema") != SCHEMA or inventory.get("source") != BASE or
        inventory.get("source_class") != "THIRD_PARTY_ARCHIVE_CANDIDATE" or
        inventory.get("vendor_provenance") != "NOT_ESTABLISHED" or
        inventory.get("product_admission") is not False or inventory.get("payload_retained") is not False):
        raise Refused("INVALID_INVENTORY")
    result = {}
    for row in inventory["versions"]:
        v = row["version"]
        if v in result or row["filename"] != name(v):
            raise Refused("DUPLICATE_OR_WRONG_VERSION")
        if (row.get("status") != "OBSERVED_CANDIDATE_BYTES" or
            type(row.get("bytes")) is not int or not 0 < row["bytes"] <= MAX_BYTES or
            not isinstance(row.get("sha256"), str) or not re.fullmatch(r"[a-f0-9]{64}", row["sha256"])):
            raise Refused("MISSING_OBSERVED_PIN")
        result[v] = (row["bytes"], row["sha256"])
    if result.get("08.25") != PIN_825:
        raise Refused("ORIGINAL_PIN_MISSING_OR_WRONG")
    return result

def check_file(path, expected):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != expected[0]:
        raise Refused("LOCAL_FILE_MISMATCH")
    with path.open("rb") as f:
        if measure(f, limit=expected[0]) != expected:
            raise Refused("LOCAL_FILE_MISMATCH")

def acquire_local(root, version, expected):
    final = root / name(version)
    if final.exists() or final.is_symlink():
        check_file(final, expected)
        return final, "VERIFIED_LOCAL_HIT"
    with tempfile.TemporaryDirectory(prefix=".fritz-stage-", dir=root) as d:
        staged = Path(d) / name(version)
        with staged.open("xb") as sink:
            result = fetch(version, sink, limit=expected[0])
        if result != expected:
            raise Refused("OBSERVED_PIN_MISMATCH")
        check_file(staged, expected)
        # Create the name atomically without replacing an existing file.
        try:
            os.link(staged, final)
        except FileExistsError:
            check_file(final, expected)
            return final, "VERIFIED_LOCAL_HIT"
        return final, "DOWNLOADED_AND_VERIFIED"

def rclone_call(args, stdout=subprocess.PIPE, timeout=180):
    cp = subprocess.run(["rclone", *args], stdin=subprocess.DEVNULL,
                        stdout=stdout, stderr=subprocess.DEVNULL, timeout=timeout, check=False)
    if cp.returncode:
        raise Refused("DRIVE_OPERATION_FAILED")
    return cp.stdout

def remote_name(remote, version):
    if not re.fullmatch(r"[A-Za-z0-9_-]+:[^:\r\n]*", remote) or remote.startswith("-"):
        raise Refused("INVALID_REMOTE")
    return remote.rstrip("/") + "/" + name(version)

def remote_entries(remote, version):
    rows = json.loads(rclone_call(["lsjson", remote, "--files-only", "--max-depth", "1"]))
    matches = [r for r in rows if r.get("Name") == name(version)]
    if len(matches) > 1:
        raise Refused("DUPLICATE_REMOTE_NAME")
    return matches

def remote_verify(remote, version, expected, root):
    entries = remote_entries(remote, version)
    if not entries:
        return False
    if entries[0].get("Size") != expected[0]:
        raise Refused("REMOTE_SIZE_MISMATCH")
    with tempfile.TemporaryDirectory(prefix=".readback-", dir=root) as d:
        readback = Path(d) / name(version)
        with readback.open("xb") as f:
            rclone_call(["cat", remote_name(remote, version), "--count", str(expected[0]+1)], stdout=f)
        try:
            check_file(readback, expected)
        except Refused:
            raise Refused("REMOTE_DIGEST_MISMATCH") from None
    return True

def acquire(root, inventory, versions, remote=None):
    if os.environ.get("GITHUB_ACTIONS") == "true":
        raise Refused("PRIVATE_EXECUTOR_REQUIRED")
    expected = pins(inventory)
    if root.is_symlink():
        raise Refused("SYMLINK_CACHE_ROOT")
    root.mkdir(parents=True, exist_ok=True)
    if remote and not shutil.which("rclone"):
        raise Refused("RCLONE_NOT_CONFIGURED")
    # The caller must use an already private remote and exclusive custody writer.
    if remote:
        remote_name(remote, versions[0])
    rows = []
    for version in versions:
        row = {"version": version, "filename": name(version), "attempt_at": now()}
        try:
            pin = expected[version]
            row.update(bytes=pin[0], sha256=pin[1])
            if remote and remote_verify(remote, version, pin, root):
                row.update(status="VERIFIED_PRIVATE_REMOTE_HIT", readback=True)
            else:
                path, mode = acquire_local(root, version, pin)
                row.update(status=mode)
                if remote:
                    rclone_call(["copyto", str(path), remote_name(remote, version), "--immutable"])
                    if not remote_verify(remote, version, pin, root):
                        raise Refused("REMOTE_READBACK_MISSING")
                    row.update(status="UPLOADED_AND_READBACK_VERIFIED", readback=True)
        except (Refused, OSError, urllib.error.URLError, subprocess.TimeoutExpired, KeyError, ValueError) as e:
            row["status"] = classify(e)
        rows.append(row)
    return {"schema": "fritz.archive.materialization/1", "source_class": "THIRD_PARTY_ARCHIVE_CANDIDATE",
            "product_admission": False, "vendor_provenance": "NOT_ESTABLISHED",
            "sharing_verified": False, "versions": rows}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="mode", required=True)
    o = sub.add_parser("observe", help="stream only: no payload retained")
    o.add_argument("--receipt", type=Path, required=True)
    o.add_argument("--versions", nargs="+", choices=VERSIONS, default=list(VERSIONS))
    a = sub.add_parser("acquire", help="trusted private machine only")
    a.add_argument("--inventory", type=Path, required=True)
    a.add_argument("--directory", type=Path, required=True)
    a.add_argument("--receipt", type=Path, required=True)
    a.add_argument("--versions", nargs="+", choices=VERSIONS, default=list(VERSIONS))
    a.add_argument("--private-rclone-remote", help="existing owner-private remote:folder; no sharing changes")
    a.add_argument("--accept-observed-candidates", action="store_true", required=True)
    args = p.parse_args()
    if len(set(args.versions)) != len(args.versions):
        p.error("duplicate version")
    try:
        if args.mode == "observe":
            result = observe(args.versions)
            ok = all(r["status"] == "OBSERVED_CANDIDATE_BYTES" for r in result["versions"])
        else:
            if args.inventory.stat().st_size > 65536:
                raise Refused("INVENTORY_SIZE_LIMIT")
            result = acquire(args.directory, json.loads(args.inventory.read_text()),
                             args.versions, args.private_rclone_remote)
            ok = all(r["status"] in ("VERIFIED_LOCAL_HIT", "DOWNLOADED_AND_VERIFIED",
                "VERIFIED_PRIVATE_REMOTE_HIT", "UPLOADED_AND_READBACK_VERIFIED") for r in result["versions"])
    except (Refused, OSError, ValueError, KeyError, TypeError) as e:
        result = {"schema": "fritz.archive.failure/1", "status": classify(e)}
        ok = False
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"result": "PASS" if ok else "FAIL", "schema": result["schema"]}))
    return 0 if ok else 2

if __name__ == "__main__":
    raise SystemExit(main())
