#!/usr/bin/env python3
"""Read-only SD8887 public firmware lineages, bounded runner, no retained firmware blobs."""
import hashlib
import json
import os
from pathlib import Path
import sys
from urllib.request import Request, urlopen

VERSIONS = [
    ("15.68.7.p189", "78d2b16af093783d40f0b8990d5d9ede8c3281d3"),
    ("15.68.1.p71", "5e523f5cd672d8fae7cdbb147d0b1fb31119414d"),
    ("15.68.7.p5", "3f82fcb36865850b733084e0c166bec99cf624a6"),
]
MAX_BYTES = 2_000_000

def download(ref):
    url = f"https://raw.githubusercontent.com/NXP/mwifiex-firmware/{ref}/mrvl/sd8887_uapsta.bin"
    req = Request(url, headers={"User-Agent": "CRE-WRT-SD8887-R02/1"})
    with urlopen(req, timeout=35) as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES or len(data) < 1024:
        raise ValueError(f"unacceptable length {len(data)}")
    return url, data

def investigate(label, commit):
    url, data = download(commit)
    # Distinct hash input is a negative control, never a second known-good version.
    bad = hashlib.sha256(data + b"\x00").hexdigest()
    good = hashlib.sha256(data).hexdigest()
    if bad == good:
        raise AssertionError("negative hash control did not distinguish mutated bytes")
    # Byte statistics are descriptive only; do not assert an ISA or executable entrypoint.
    hist = [0] * 256
    for b in data:
        hist[b] += 1
    return {
        "version_label": label, "source_commit": commit, "source_url": url,
        "size": len(data), "sha256": good, "sha256_mutated_negative": bad,
        "head_16_hex": data[:16].hex(),
        "distinct_byte_values": sum(n != 0 for n in hist),
        "zero_byte_count": hist[0],
        "trailing_zero_byte_count": len(data) - len(data.rstrip(b"\x00")),
        "interpretation": "binary provenance and bounded byte inventory only; firmware structure/ISA unproven"
    }

def main():
    folder = Path(os.getenv("WRT_EVIDENCE_DIR", "/tmp/wrt-cre-r02-evidence"))
    folder.mkdir(parents=True, exist_ok=True)
    report = {
        "schema": "wrt-cre-sd8887-parallel-recovery-r02-v1",
        "target": "WRT3200ACM auxiliary Marvell 88W8887",
        "cre_connection": "public preflight only; live CRE runtime not connected",
        "controls": {"device_access": "DENIED", "radio": "DENIED", "firmware_write": "DENIED", "firmware_bytes_in_artifact": False},
        "execution": {"repository": os.getenv("GITHUB_REPOSITORY"), "run_id": os.getenv("GITHUB_RUN_ID"), "sha": os.getenv("GITHUB_SHA"), "runner": os.getenv("RUNNER_OS")},
        "samples": [], "verdict": "NOT_RUN"
    }
    try:
        for label, commit in VERSIONS:
            report["samples"].append(investigate(label, commit))
        hashes = [s["sha256"] for s in report["samples"]]
        sizes = [s["size"] for s in report["samples"]]
        if len(set(hashes)) != len(hashes):
            report["verdict"] = "NEEDS_REVIEW_SAME_BINARY_ACROSS_REVISIONS"
        else:
            report["comparison"] = {"distinct_sha256_count": len(set(hashes)), "size_range_bytes": [min(sizes), max(sizes)]}
            report["verdict"] = "PASS_PUBLIC_CORPUS_INVENTORY_ONLY"
    except Exception as ex:
        report["verdict"] = "BLOCKED"
        report["error"] = {"type": type(ex).__name__, "message": str(ex)[:250]}
    (folder / "sd8887-metadata.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(report["verdict"])
    return 0 if report["verdict"] == "PASS_PUBLIC_CORPUS_INVENTORY_ONLY" else 1

if __name__ == "__main__":
    sys.exit(main())
