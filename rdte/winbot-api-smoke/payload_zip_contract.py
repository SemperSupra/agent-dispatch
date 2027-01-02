"""Validate the fixed offline Windows diagnostic ZIP before extraction.

This is a narrow format contract for the existing packager (regular files,
three top-level trees), not a general-purpose archive extractor or provenance
attestation. The caller must first verify the expected archive SHA256.
"""
import stat


MAX_FILES = 50_000
MAX_EXPANDED_BYTES = 256 * 1024 * 1024
ROOTS = {"python", "api", "packages"}
REQUIRED = {"python/python.exe", "python/python312._pth", "api/run_smoke.py"}
RESERVED = {"con", "prn", "aux", "nul", "conin$", "conout$"} | {
    f"{prefix}{digit}" for prefix in ("com", "lpt") for digit in range(1, 10)
}


def check_component(part):
    if (not part or part in (".", "..") or part[-1] in " ."
            or len(part) > 255 or not part.isascii()
            or any(ord(c) < 32 or ord(c) == 127 or c in '<>:"\\|?*' for c in part)
            or part.split(".", 1)[0].rstrip(" ").lower() in RESERVED):
        raise ValueError("UNSAFE_WINDOWS_ZIP_PATH")


def validate_payload_zip(archive):
    """Reject unsafe, ambiguous or unbounded Windows member layouts."""
    entries = archive.infolist()
    if not 0 < len(entries) <= MAX_FILES:
        raise ValueError("ZIP_MEMBER_COUNT_INVALID")
    total = 0
    files = set()
    directories = set()
    spellings = {}
    for entry in entries:
        name = entry.filename
        parts = name.split("/")
        if (entry.orig_filename != name or entry.is_dir() or len(parts) < 2
                or len(parts) > 20 or parts[0] not in ROOTS or len(name) > 512):
            raise ValueError("UNSAFE_WINDOWS_ZIP_PATH")
        for part in parts:
            check_component(part)
        file_type = stat.S_IFMT(entry.external_attr >> 16)
        if (file_type not in (0, stat.S_IFREG) or entry.external_attr & 0x10
                or entry.flag_bits & 1 or entry.file_size < 0):
            raise ValueError("ZIP_MEMBER_NOT_REGULAR_FILE")
        total += entry.file_size
        if total > MAX_EXPANDED_BYTES:
            raise ValueError("ZIP_EXPANDED_SIZE_LIMIT")
        for i in range(1, len(parts) + 1):
            prefix = "/".join(parts[:i])
            folded = prefix.lower()
            previous = spellings.setdefault(folded, prefix)
            if previous != prefix:
                raise ValueError("WINDOWS_ZIP_CASE_COLLISION")
            if i < len(parts):
                if folded in files:
                    raise ValueError("WINDOWS_ZIP_FILE_DIRECTORY_COLLISION")
                directories.add(folded)
            else:
                if folded in files or folded in directories:
                    raise ValueError("WINDOWS_ZIP_FILE_DIRECTORY_COLLISION")
                files.add(folded)
    if not REQUIRED.issubset(files) or not any(p.startswith("packages/") for p in files):
        raise ValueError("ZIP_REQUIRED_PAYLOAD_MISSING")
    return {"file_count": len(entries), "expanded_bytes": total}
