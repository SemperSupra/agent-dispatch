"""Independent host-side inventory of an admitted WinBot diagnostic seed.

This does not authorize guest execution or attest to an operating-system boot,
issuer, WinInspect, KVM/TrueNAS provider, or lifecycle cleanup. The expected
manifest and payload digests MUST come from the admitted producer, not from the
seed being inspected. Linux read-only staging/ISO preparation use only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat

SHA256 = re.compile(r"[0-9a-f]{64}\Z", flags=re.ASCII)
RUNTIME_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z", flags=re.ASCII)
RESERVED_WINDOWS = {"con", "prn", "aux", "nul", "conin$", "conout$"} | {
    f"{prefix}{i}" for prefix in ("com", "lpt") for i in range(1, 10)
}
SCHEMA = "winbot-public-diagnostic-seed/v1"
KEYS = frozenset({"schema", "classification", "nonce", "payload_sha256",
                  "drain_sha256", "files", "desktop_control_accepted",
                  "provider_accepted"})
MAX_MANIFEST = 65536
MAX_FILES = 128
MAX_BYTES = 256 * 1024 * 1024
RUNTIME_MANDATORY = frozenset({"python.exe", "python312.dll", "python312.zip",
                               "python312._pth", "portable_guest_receipt.py",
                               "payload_zip_contract.py"})
# O_NONBLOCK must be present at open(), not applied after fstat(): an
# attacker-supplied FIFO would otherwise block forever before it can be denied.
# This verifier never writes to the inspected seed. Nonblocking reads on
# ordinary regular files retain ordinary file semantics.
FLAGS_FILE = (os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) |
              getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
FLAGS_DIR = FLAGS_FILE | getattr(os, "O_DIRECTORY", 0)


class Refused(ValueError):
    pass


def digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def strict_json(raw: bytes):
    def distinct(pairs):
        value = {}
        for k, v in pairs:
            if k in value:
                raise Refused("DUPLICATE_MANIFEST_FIELD")
            value[k] = v
        return value

    def no_constant(_):
        raise Refused("NONFINITE_JSON")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=distinct,
                          parse_constant=no_constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise Refused("INVALID_MANIFEST_JSON") from exc


def required_hash(value, key):
    if not isinstance(value, str) or SHA256.fullmatch(value) is None:
        raise Refused("INVALID_" + key.upper())


def read_regular(parent_fd: int, name: str, max_bytes: int) -> tuple[str, int, bytes | None]:
    """Open a single non-symlink regular file relative to a pinned dirfd.

    Manifest is returned as bytes; other files are hashed without buffering.
    """
    fd = os.open(name, FLAGS_FILE, dir_fd=parent_fd)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_size <= 0 or before.st_size > max_bytes):
            raise Refused("UNOWNED_OR_UNBOUNDED_FILE")
        h = hashlib.sha256()
        count = 0
        parts = [] if name == "manifest.json" else None
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            count += len(chunk)
            if count > max_bytes:
                raise Refused("FILE_EXCEEDS_BOUND")
            h.update(chunk)
            if parts is not None:
                parts.append(chunk)
        after = os.fstat(fd)
        if (count != before.st_size or before.st_ino != after.st_ino
                or before.st_dev != after.st_dev or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns or before.st_size != after.st_size):
            raise Refused("FILE_CHANGED_DURING_VERIFICATION")
        return h.hexdigest(), count, b"".join(parts) if parts is not None else None
    finally:
        os.close(fd)


def verify_seed(root: str | os.PathLike, expected_nonce: str,
                expected_manifest_sha256: str, expected_payload_sha256: str,
                expected_drain_sha256: str) -> dict:
    """Match independent source identities against all files, never promote HIL."""
    for value, field in ((expected_nonce, "nonce"),
                         (expected_manifest_sha256, "manifest_sha256"),
                         (expected_payload_sha256, "payload_sha256"),
                         (expected_drain_sha256, "drain_sha256")):
        required_hash(value, field)
    if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")
            and bool(getattr(os, "O_NONBLOCK", 0)) and os.name == "posix"):
        raise Refused("LINUX_HOST_REQUIRED")
    try:
        root_fd = os.open(root, FLAGS_DIR)
    except OSError as exc:
        raise Refused("SEED_ROOT_UNAVAILABLE") from exc
    try:
        st = os.fstat(root_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise Refused("SEED_ROOT_NOT_DIRECTORY")
        # Flat structure on purpose: nested paths, symlinks, directories
        # outside runtime and Windows case collisions are never accepted.
        if sorted(os.listdir(root_fd)) != ["manifest.json", "runtime", "winbot-api.zip", "winbot-job-drain.test.exe"]:
            raise Refused("EXTRA_OR_MISSING_SEED_ENTRY")
        manifest_digest, manifest_size, raw = read_regular(root_fd, "manifest.json", MAX_MANIFEST)
        if manifest_digest != expected_manifest_sha256:
            raise Refused("MANIFEST_DIGEST_MISMATCH")
        data = strict_json(raw)
        if not isinstance(data, dict) or set(data) != KEYS or data["schema"] != SCHEMA:
            raise Refused("MANIFEST_SCHEMA_MISMATCH")
        if (data["classification"] != "DATA_ONLY_NOT_LAUNCH_AUTHORITY"
                or data["provider_accepted"] is not False
                or data["desktop_control_accepted"] is not False):
            raise Refused("UNSUPPORTED_MANIFEST_CAPABILITY_CLAIM")
        for key, expected in (("nonce", expected_nonce),
                              ("payload_sha256", expected_payload_sha256),
                              ("drain_sha256", expected_drain_sha256)):
            if data.get(key) != expected:
                raise Refused("MANIFEST_EXPECTATION_MISMATCH")
        declared = data["files"]
        if not isinstance(declared, dict) or not 8 <= len(declared) <= MAX_FILES:
            raise Refused("INVALID_FILE_MANIFEST")
        for name, value in declared.items():
            if not isinstance(name, str) or name in ("manifest.json", "runtime"):
                raise Refused("INVALID_MANIFEST_PATH")
            required_hash(value, "file_digest")
        runtime_fd = os.open("runtime", FLAGS_DIR, dir_fd=root_fd)
        try:
            names = os.listdir(runtime_fd)
            if len(names) > MAX_FILES - 2 or not RUNTIME_MANDATORY.issubset(names):
                raise Refused("RUNTIME_LAYOUT_MISMATCH")
            lowered = set()
            for name in names:
                if (RUNTIME_NAME.fullmatch(name) is None or name[-1] in ". "
                        or name.split(".", 1)[0].lower() in RESERVED_WINDOWS):
                    raise Refused("INVALID_WINDOWS_RUNTIME_FILENAME")
                low = name.lower()
                if low in lowered:
                    raise Refused("WINDOWS_FILENAME_CASE_COLLISION")
                lowered.add(low)
            all_names = {"winbot-api.zip", "winbot-job-drain.test.exe"} | {"runtime/" + name for name in names}
            if set(declared) != all_names:
                raise Refused("MANIFEST_FILE_CENSUS_MISMATCH")
            total = manifest_size
            for logical in sorted(all_names):
                directory, filename = (runtime_fd, logical[8:]) if logical.startswith("runtime/") else (root_fd, logical)
                h, size, _ = read_regular(directory, filename, MAX_BYTES - total)
                total += size
                if h != declared[logical]:
                    raise Refused("FILE_DIGEST_MISMATCH")
            if (declared["winbot-api.zip"] != expected_payload_sha256
                    or declared["winbot-job-drain.test.exe"] != expected_drain_sha256):
                raise Refused("PAYLOAD_IDENTITY_MISMATCH")
            return {"classification": "SEED_INVENTORY_MATCHED_NOT_GUEST_PROOF",
                    "manifest_sha256": manifest_digest, "file_count": len(all_names),
                    "verified_bytes": total, "desktop_control_accepted": False,
                    "provider_accepted": False, "guest_executed": False}
        finally:
            os.close(runtime_fd)
    except (OSError, UnicodeError, OverflowError) as exc:
        raise Refused("SEED_PATH_UNAVAILABLE") from exc
    finally:
        os.close(root_fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seed_dir")
    parser.add_argument("nonce")
    parser.add_argument("manifest_sha256")
    parser.add_argument("payload_sha256")
    parser.add_argument("drain_sha256")
    args = parser.parse_args()
    try:
        result = verify_seed(args.seed_dir, args.nonce, args.manifest_sha256,
                             args.payload_sha256, args.drain_sha256)
    except Refused as exc:
        print(json.dumps({"classification": str(exc), "provider_accepted": False,
                          "desktop_control_accepted": False, "guest_executed": False}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
