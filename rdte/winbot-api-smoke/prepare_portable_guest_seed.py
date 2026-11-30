"""Stage a data-only seed for the already-qualified public Windows diagnostic.

Use an owned, private staging parent. The provider may turn the result into
read-only media; this helper does not mount anything, launch a guest, install
software, authorize an interpreter, alter execution policy or grant control.
The expected artifact identities must come from an independently admitted
build, not from this seed's own manifest.
"""
import argparse
import hashlib
import os
import json
from pathlib import Path
import re
import shutil
import stat
import zipfile

from payload_zip_contract import validate_payload_zip


SOURCE = Path(__file__).resolve().parent
HELPERS = {
    "portable_guest_receipt.py": "57d0e797b01f036aefb0f23d2ce7ce46695a44d77d6d2f4e334642916ec142fb",
    "payload_zip_contract.py": "8d68d2c496843f26364ec81dd1e0223205a70991103eb3bdf214b19e37b74645",
}
SHA256 = re.compile(r"[0-9a-f]{64}")
MAX_PAYLOAD_BYTES = 256 * 1024 * 1024
MAX_DRAIN_BYTES = 64 * 1024 * 1024
REQUIRED_RUNTIME = {"python.exe", "python312.dll", "python312.zip", "python312._pth"}
BOOTSTRAP_PTH = b"python312.zip\n.\n"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def copy_bound(source, dest, expected, limit):
    # Sources are admitted files in the owned staging workspace. Copy once,
    # bound the bytes read, and verify the copy rather than re-opening source
    # after verification. No arbitrary paths are taken from an archive.
    if not isinstance(expected, str) or not SHA256.fullmatch(expected):
        raise ValueError("INVALID_EXPECTED_DIGEST")
    st = source.lstat()
    if not stat.S_ISREG(st.st_mode) or not 0 < st.st_size <= limit:
        raise ValueError("SEED_SOURCE_NOT_BOUNDED_REGULAR_FILE")
    hasher = hashlib.sha256()
    size = 0
    with source.open("rb") as src, dest.open("xb") as dst:
        while chunk := src.read(1024 * 1024):
            size += len(chunk)
            if size > limit:
                raise ValueError("SEED_SOURCE_SIZE_LIMIT")
            dst.write(chunk)
            hasher.update(chunk)
    if size != st.st_size or hasher.hexdigest() != expected:
        raise ValueError("SEED_SOURCE_DIGEST_MISMATCH")


def copy_pinned_helper(source, dest, expected):
    """Accept a CRLF checkout only if its canonical LF bytes match the pin.

    Git may materialize text files with CRLF on Windows hosts. The admitted
    source identity is the exact LF Git-blob payload, not arbitrary rewritten
    source. Only canonicalized bytes that match the immutable SHA256 pin are
    staged for execution. Binary payloads never enter this normalization path.
    """
    if not isinstance(expected, str) or not SHA256.fullmatch(expected):
        raise ValueError("INVALID_EXPECTED_DIGEST")
    before = source.lstat()
    limit = 128 * 1024
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or not 0 < before.st_size <= limit):
        raise ValueError("SEED_SOURCE_NOT_BOUNDED_REGULAR_FILE")
    with source.open("rb") as stream:
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    if (len(raw) != before.st_size or after.st_ino != before.st_ino
            or after.st_dev != before.st_dev or
            after.st_size != before.st_size or
            after.st_mtime_ns != before.st_mtime_ns):
        raise ValueError("SEED_SOURCE_CHANGED_DURING_READ")
    canonical = raw.replace(b"\r\n", b"\n")
    if hashlib.sha256(canonical).hexdigest() != expected:
        raise ValueError("SEED_SOURCE_DIGEST_MISMATCH")
    with dest.open("xb") as output:
        output.write(canonical)


def stage(payload, payload_sha, drain, drain_sha, nonce, output):
    if not isinstance(nonce, str) or not SHA256.fullmatch(nonce):
        raise ValueError("INVALID_NONCE")
    # An existing seed is never modified, including on failure.
    output.mkdir(mode=0o700, exist_ok=False)
    try:
        bundle = output / "winbot-api.zip"
        binary = output / "winbot-job-drain.test.exe"
        copy_bound(payload, bundle, payload_sha, MAX_PAYLOAD_BYTES)
        copy_bound(drain, binary, drain_sha, MAX_DRAIN_BYTES)
        runtime = output / "runtime"
        runtime.mkdir()
        with zipfile.ZipFile(bundle) as archive:
            validate_payload_zip(archive)
            members = [entry for entry in archive.infolist()
                       if entry.filename.startswith("python/")]
            names = {entry.filename.removeprefix("python/") for entry in members}
            if not REQUIRED_RUNTIME.issubset(names):
                raise ValueError("SEED_RUNTIME_INCOMPLETE")
            # The public embeddable Python distribution is flat. Refuse an
            # unexpected layout rather than accidentally overlay a helper.
            if any("/" in name or name.lower() in HELPERS for name in names):
                raise ValueError("SEED_RUNTIME_LAYOUT_MISMATCH")
            for entry in members:
                name = entry.filename.removeprefix("python/")
                with archive.open(entry) as src, (runtime / name).open("xb") as dst:
                    shutil.copyfileobj(src, dst)
        # Only this bootstrap copy changes the import path; the pinned API
        # ZIP remains untouched and uses its own original _pth in the guest.
        (runtime / "python312._pth").write_bytes(BOOTSTRAP_PTH)
        for name, expected in HELPERS.items():
            copy_pinned_helper(SOURCE / name, runtime / name, expected)
        manifest = {
            "schema": "winbot-public-diagnostic-seed/v1",
            "classification": "DATA_ONLY_NOT_LAUNCH_AUTHORITY",
            "nonce": nonce,
            "payload_sha256": payload_sha,
            "drain_sha256": drain_sha,
            "files": {path.relative_to(output).as_posix(): digest(path)
                      for path in sorted(output.rglob("*")) if path.is_file()},
            "desktop_control_accepted": False,
            "provider_accepted": False,
        }
        with (output / "manifest.json").open("x", encoding="utf-8") as stream:
            json.dump(manifest, stream, sort_keys=True, indent=2)
            stream.write("\n")
        return manifest
    except BaseException:
        # Only the newly created owned directory is removed; caller is
        # responsible for protecting its parent and attesting final teardown.
        shutil.rmtree(output)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path)
    parser.add_argument("payload_sha256")
    parser.add_argument("drain", type=Path)
    parser.add_argument("drain_sha256")
    parser.add_argument("nonce")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage(args.payload, args.payload_sha256, args.drain, args.drain_sha256,
          args.nonce, args.output)
    print("WINBOT_DIAGNOSTIC_SEED_STAGED_NOT_EXECUTED")


if __name__ == "__main__":
    main()
