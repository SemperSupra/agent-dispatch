#!/usr/bin/env python3
"""Public-artifact WRT3200ACM CRE consumer preflight. No device interaction."""
import hashlib
import json
import os
import pathlib
import sys
import urllib.request

PIN = "db97edf20fadea2617805006f5230665fadc6a8c"
URL = f"https://raw.githubusercontent.com/kaloz/mwlwifi/{PIN}/bin/firmware/88W8964.bin"
EXPECTED_SHA256 = "ca23f5bb730fde399359a716481651c120e09c299d4e6bbec6fe718c6e87e751"
EXPECTED_SIZE = 451040

def main():
    outdir = pathlib.Path(os.environ.get("WRT_EVIDENCE_DIR", "/tmp/wrt-cre-r01-evidence"))
    outdir.mkdir(parents=True, exist_ok=True)
    report = {
        "schema": "wrt-cre-public-preflight-v1",
        "target": {"device": "Linksys WRT3200ACM v1", "board": "rango", "component": "88W8964", "firmware_version": "9.3.2.12"},
        "source": {"url": URL, "revision": PIN, "sha256_expected": EXPECTED_SHA256, "size_expected": EXPECTED_SIZE},
        "execution": {"plane": "public-github-actions", "repo": os.getenv("GITHUB_REPOSITORY"), "run_id": os.getenv("GITHUB_RUN_ID"), "workflow_sha": os.getenv("GITHUB_SHA"), "runner_os": os.getenv("RUNNER_OS")},
        "cre": {"status": "contract-preflight-only", "live_runtime_connected": False, "physical_actuators_admitted": False, "sensor": "artifact-identity"},
        "controls": {"physical_device_access": "denied", "rf": "denied", "flashing": "denied", "negative_checksum_control": None},
        "observations": {},
        "verdict": "NOT_RUN"
    }
    try:
        request = urllib.request.Request(URL, headers={"User-Agent": "WRT-CRE-public-preflight/1"})
        with urllib.request.urlopen(request, timeout=40) as response:
            # Bound download; no files containing proprietary firmware are written/uploaded.
            blob = response.read(EXPECTED_SIZE + 1)
        digest = hashlib.sha256(blob).hexdigest()
        report["observations"] = {"size": len(blob), "sha256": digest, "first_16_bytes_hex": blob[:16].hex()}
        report["controls"]["negative_checksum_control"] = hashlib.sha256(blob + b"\x00").hexdigest() != EXPECTED_SHA256
        if len(blob) != EXPECTED_SIZE or digest != EXPECTED_SHA256:
            report["verdict"] = "FAIL_IDENTITY"
        elif not report["controls"]["negative_checksum_control"]:
            report["verdict"] = "FAIL_NEGATIVE_CONTROL"
        else:
            report["verdict"] = "PASS_ARTIFACT_IDENTITY_ONLY"
    except Exception as exc:
        report["verdict"] = "BLOCKED_ACQUISITION"
        report["error"] = {"type": type(exc).__name__, "detail": str(exc)[:250]}
    (outdir / "evidence.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"verdict": report["verdict"], "evidence": str(outdir / "evidence.json")}))
    return 0 if report["verdict"] == "PASS_ARTIFACT_IDENTITY_ONLY" else 1

if __name__ == "__main__":
    sys.exit(main())
