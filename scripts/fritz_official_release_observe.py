#!/usr/bin/env python3
"""Observe an exact official public release, retaining metadata only.

This is a source observation, never selection, firmware execution, vendor
signature validation, rights adjudication or product admission.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import time
import urllib.error
import urllib.request

URL = "https://download.avm.de/fritzbox/fritzbox-7590/deutschland/fritz.os/FRITZ.Box_7590-08.51.image"
FILENAME = "FRITZ.Box_7590-08.51.image"
EXPECTED_BYTES = 43601920
MAX_BYTES = 96 * 1024 * 1024

class Refused(RuntimeError):
    pass

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Refused("REDIRECT_REFUSED")

def observe_stream(stream, expected_size, max_bytes, deadline):
    if type(expected_size) is not int or not 0 < expected_size <= max_bytes:
        raise Refused("INVALID_SIZE_PIN")
    h = hashlib.sha256()
    total = 0
    while True:
        if time.monotonic() >= deadline:
            raise Refused("DEADLINE")
        chunk = stream.read(1024 * 1024)
        if not isinstance(chunk, bytes):
            raise Refused("INVALID_STREAM")
        if not chunk:
            break
        total += len(chunk)
        if total > expected_size or total > max_bytes:
            raise Refused("SIZE_MISMATCH")
        h.update(chunk)
    if total != expected_size:
        raise Refused("SIZE_MISMATCH")
    return total, h.hexdigest()

def observe(opener=None):
    outcome = {
        "schema": "fritz.official-release-observation/1",
        "model": "FRITZ!Box 7590", "region": "de", "version": "8.51",
        "filename": FILENAME, "source": URL,
        "expectedBytes": EXPECTED_BYTES,
        "observedBytes": None, "observedSha256": None,
        "status": "NOT_OBSERVED", "vendorSignatureVerified": False,
        "productAdmission": False, "firmwareExecuted": False,
        "payloadRetained": False,
    }
    if opener is None:
        opener = urllib.request.build_opener(NoRedirect()).open
    try:
        req = urllib.request.Request(URL, headers={"Accept-Encoding":"identity","User-Agent":"ReleaseIdentityObserver/1"})
        with opener(req, timeout=30) as response:
            if response.status != 200 or response.geturl() != URL:
                raise Refused("HTTP_OR_REDIRECT")
            length = response.headers.get("Content-Length")
            if length is not None and (not length.isdecimal() or int(length) != EXPECTED_BYTES):
                raise Refused("LENGTH_HEADER_MISMATCH")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise Refused("ENCODING_REFUSED")
            size, digest = observe_stream(response, EXPECTED_BYTES, MAX_BYTES, time.monotonic()+180)
            outcome.update(status="OFFICIAL_HTTPS_BYTES_OBSERVED", observedBytes=size, observedSha256=digest)
    except Refused as exc:
        outcome["status"] = str(exc)
    except urllib.error.HTTPError as exc:
        outcome.update(status="HTTP_FAILURE", httpStatus=exc.code)
    except (OSError, TimeoutError, urllib.error.URLError):
        outcome["status"] = "TRANSPORT_FAILURE"
    return outcome

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--receipt", type=Path, required=True)
    args = p.parse_args()
    outcome = observe()
    args.receipt.parent.mkdir(parents=True, exist_ok=True)
    args.receipt.write_text(json.dumps(outcome, indent=2, sort_keys=True)+"\n")
    print(json.dumps({"status":outcome["status"]}))
    return 0 if outcome["status"] == "OFFICIAL_HTTPS_BYTES_OBSERVED" else 2

if __name__ == "__main__":
    raise SystemExit(main())
