"""Post-result exploratory regression iteration; not held-out efficacy evidence.

R1 remains frozen and supplies the original 300 cases. These two additional
cases were designed after observing a surviving missing-length-binding fault:
they vary only manifest size_bytes while preserving the payload and its valid
SHA-256. They establish targeted regression coverage, not an independent
measurement of the original method's defect-detection effectiveness.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re


def _load_frozen_r1():
    # Resolve the sibling explicitly so import-by-spec callers need no sys.path
    # changes and cannot accidentally select an unrelated module named properties.
    path = Path(__file__).resolve().with_name("properties.py")
    spec = importlib.util.spec_from_file_location("_packet_properties_frozen_r1_for_r2", path)
    if spec is None or spec.loader is None:
        raise ImportError("Cannot load the frozen sibling properties.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_R1 = _load_frozen_r1()


def run_suite(module, seed: int) -> dict:
    """Retain R1's ledger and append two isolated size-binding regressions."""
    result = _R1.run_suite(module, seed)
    denied_type = getattr(module, "Denied", None)
    if not isinstance(denied_type, type) or not issubclass(denied_type, BaseException):
        denied_type = None

    payload = b"r2-size-binding-fixture\n"
    source = "c" * 40
    revision = "rev-r2"
    template = {
        "schema": "artifact-packet/v1",
        "artifact_id": "r2-length-fixture",
        "source_sha": source,
        "data_class": "public-synthetic",
        "locator": "fixture://r2-bucket/r2-object",
        "revision": revision,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "size_bytes": len(payload),
    }
    for label, delta in (("minus-one", -1), ("plus-one", 1)):
        doc = dict(template, size_bytes=len(payload) + delta)
        raw = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
        record = {
            "id": "r2-post-result-exploratory/manifest-size-" + label,
            "expected": "DENY",
            "observed": "ERROR",
            "pass": False,
        }
        result["invocation_count"] += 1
        try:
            module.verify(raw, trusted_source_sha=source,
                          observed_revision=revision, payload=payload)
            record["observed"] = "ACCEPT"
            record["error_code"] = "UNEXPECTED_ACCEPT"
        except BaseException as exc:
            if denied_type is not None and isinstance(exc, denied_type):
                record["observed"] = "DENY"
                record["pass"] = True
                message = str(exc)
                record["error_code"] = message if re.fullmatch(r"[A-Z][A-Z0-9_]{0,79}", message) else "DENIED_NON_CODE"
            else:
                record["observed"] = "ERROR"
                record["error_code"] = "UNEXPECTED_" + type(exc).__name__[:60]
        result["cases"].append(record)
    return result
