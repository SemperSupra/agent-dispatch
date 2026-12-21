"""Public-safe TrueNAS 25.04.2.6 guest ISO provisioning and held manifest helpers."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import urllib.request

TARGET_VERSION = "25.04.2.6"
ISO_NAME = "TrueNAS-SCALE-25.04.2.6.iso"
ISO_URL = (
    "https://download.truenas.com/TrueNAS-SCALE-Fangtooth/"
    "25.04.2.6/TrueNAS-SCALE-25.04.2.6.iso"
)
SHA256_URL = (
    "https://download.truenas.com/TrueNAS-SCALE-Fangtooth/"
    "25.04.2.6/TrueNAS-SCALE-25.04.2.6.iso.sha256"
)
CAPSULE_ROUTE = "bce-retained"

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def sha256_file(path):
    """Return the lowercase SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_sha256_sidecar(text, expected_filename=ISO_NAME):
    """Validate and extract a 64-hex SHA-256 digest from a sidecar file."""
    if not isinstance(text, str):
        raise ValueError("invalid_sha256_sidecar")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if len(lines) != 1:
        raise ValueError("invalid_sha256_sidecar")
    parts = lines[0].split()
    if len(parts) == 1:
        digest = parts[0]
    elif len(parts) == 2:
        digest, filename = parts
        if filename.startswith("*"):
            filename = filename[1:]
        if not filename or (expected_filename is not None and filename != expected_filename):
            raise ValueError("invalid_sha256_sidecar")
    else:
        raise ValueError("invalid_sha256_sidecar")
    if not _HEX64_RE.fullmatch(digest):
        raise ValueError("invalid_sha256_sidecar")
    return digest.lower()


def build_manifest_payload(*, occurrence_id, image_path, image_sha256, approved=False):
    """Build a retained-route guest manifest payload; never self-approves by default."""
    if not isinstance(occurrence_id, str) or not occurrence_id.strip():
        raise ValueError("invalid_occurrence_id")
    if not isinstance(image_path, (str, Path)) or not str(image_path).strip():
        raise ValueError("invalid_image_path")
    if not isinstance(image_sha256, str) or not _HEX64_RE.fullmatch(image_sha256):
        raise ValueError("invalid_image_sha256")
    return {
        "approved": bool(approved),
        "occurrence_id": occurrence_id.strip(),
        "capsule_route": CAPSULE_ROUTE,
        "image": str(image_path),
        "image_sha256": image_sha256.lower(),
        "target_version": TARGET_VERSION,
    }


def provision_iso(dest_dir, *, fetcher=None, expected_sha256=None):
    """Fetch the pinned ISO + SHA-256 sidecar, verify digest, and hold admission."""
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str) or not _HEX64_RE.fullmatch(expected_sha256):
            raise ValueError("invalid_expected_sha256")
        expected_sha256 = expected_sha256.lower()

    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    fetch = fetcher if fetcher is not None else urllib.request.urlretrieve

    sidecar_path = dest / f"{ISO_NAME}.sha256"
    iso_path = dest / ISO_NAME

    fetch(SHA256_URL, sidecar_path)
    sidecar_sha256 = parse_sha256_sidecar(
        sidecar_path.read_text(encoding="utf-8"),
        expected_filename=ISO_NAME,
    )
    if expected_sha256 is not None and sidecar_sha256 != expected_sha256:
        raise ValueError("sidecar_sha256_mismatch")

    fetch(ISO_URL, iso_path)
    digest = sha256_file(iso_path)
    if digest != sidecar_sha256 or (expected_sha256 is not None and digest != expected_sha256):
        iso_path.unlink(missing_ok=True)
        raise ValueError("iso_sha256_mismatch")

    return {
        "iso_path": str(iso_path),
        "iso_sha256": digest,
        "target_version": TARGET_VERSION,
        "admission": "HELD",
    }


class _FailClosedParser(argparse.ArgumentParser):
    """ArgumentParser that raises ValueError so main() can fail closed with JSON."""

    def error(self, message):
        raise ValueError(message)


def _build_parser():
    parser = _FailClosedParser(
        description="Non-authorizing TrueNAS 25.04.2.6 guest ISO provisioning CLI",
    )
    parser.add_argument("--dest-dir", type=Path, required=True)
    parser.add_argument("--occurrence-id", default=None)
    parser.add_argument("--manifest-out", type=Path, default=None)
    parser.add_argument("--expected-sha256", default=None)
    return parser


def main(argv=None):
    """CLI entrypoint; fails closed with exit code 2 and JSON error payload."""
    try:
        parser = _build_parser()
        args = parser.parse_args(argv)
        result = dict(
            provision_iso(
                args.dest_dir,
                expected_sha256=args.expected_sha256,
            )
        )
        if args.manifest_out is not None:
            manifest = build_manifest_payload(
                occurrence_id=args.occurrence_id,
                image_path=result["iso_path"],
                image_sha256=result["iso_sha256"],
                approved=False,
            )
            args.manifest_out.parent.mkdir(parents=True, exist_ok=True)
            args.manifest_out.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            result["manifest_path"] = str(args.manifest_out)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (ValueError, OSError) as exc:
        error_msg = str(exc) or type(exc).__name__
        print(json.dumps({"error": error_msg, "admission": "HELD"}, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
