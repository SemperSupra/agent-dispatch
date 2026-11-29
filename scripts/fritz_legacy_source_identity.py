#!/usr/bin/env python3
"""Offline-style exact-byte acquisition proof for a historical public firmware archive.

Third-party archive provenance is NOT official vendor provenance. No extracted
firmware, payload, or arbitrary exception message is retained or published.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import urllib.error
import urllib.request

SOURCE_URL = (
    "https://avm.ottertel.de/fritzbox/fritzbox-7590/"
    "deutschland/fritz.os/FRITZ.Box_7590-08.25.image"
)
EXPECTED_SHA256 = "267ef427337d2141736ad6ed5d9389722a6a1234dd590bb7d4ebf11a00616c0d"
EXPECTED_BYTES = 42393600
CHUNK_BYTES = 64 * 1024


def verify_stream(stream, expected_size=EXPECTED_BYTES, expected_sha256=EXPECTED_SHA256):
    """Verify without writing the source image to disk or retaining raw bytes."""
    if type(expected_size) is not int or expected_size <= 0:
        raise ValueError("invalid expected length")
    if not isinstance(expected_sha256, str) or len(expected_sha256) != 64:
        raise ValueError("invalid expected SHA256")
    digest = hashlib.sha256()
    length = 0
    while True:
        data = stream.read(CHUNK_BYTES)
        if not isinstance(data, bytes):
            raise ValueError("invalid stream payload")
        if not data:
            break
        length += len(data)
        if length > expected_size:
            return {"result": "SIZE_MISMATCH", "contentIdentityVerified": False}
        digest.update(data)
    if length != expected_size:
        return {"result": "SIZE_MISMATCH", "contentIdentityVerified": False}
    if digest.hexdigest() != expected_sha256:
        return {"result": "DIGEST_MISMATCH", "contentIdentityVerified": False}
    return {"result": "CONTENT_IDENTITY_MATCH", "contentIdentityVerified": True}


def acquire_and_verify(opener=urllib.request.urlopen):
    request = urllib.request.Request(SOURCE_URL, headers={"User-Agent": "FritzIdentityProbe/1"})
    try:
        with opener(request, timeout=35) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                return {"result": "HTTP_ERROR", "contentIdentityVerified": False,
                        "httpStatus": int(status) if isinstance(status, int) else None}
            return verify_stream(response)
    except urllib.error.HTTPError as exc:
        return {"result": "HTTP_ERROR", "contentIdentityVerified": False,
                "httpStatus": exc.code if isinstance(exc.code, int) else None}
    except (OSError, TimeoutError, urllib.error.URLError):
        return {"result": "TRANSPORT_ERROR", "contentIdentityVerified": False}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--receipt", required=True)
    args = p.parse_args()
    outcome = acquire_and_verify()
    receipt = {
        "schemaVersion": 1,
        "experiment": "fritz-legacy-image-source-identity/v1",
        "sourceClass": "third-party-public-archive-candidate",
        "sourceHost": "avm.ottertel.de",
        "vendorSourceProvenance": "NOT_ESTABLISHED",
        "expectedSha256": EXPECTED_SHA256,
        "expectedBytes": EXPECTED_BYTES,
        "firmwarePayloadRetained": False,
        "proprietaryPayloadPublished": False,
        "physicalRouterContact": False,
        "firmwareExecuted": False,
        "sourceAcceptedForProduct": False,
        **outcome,
    }
    receipt_path = Path(args.receipt)
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"result": receipt["result"], "contentIdentityVerified": receipt["contentIdentityVerified"]}))
    return 0 if receipt["contentIdentityVerified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
