#!/usr/bin/env python3
"""Project public-safe FRITZ M1 execution receipts into a bounded CRE consumer contract.

A projection is NOT independent instrumentation, hardware truth, or permission
to perform an actuator. Never pass through source stdout, network topology,
session data, firmware contents, or arbitrary keys.
"""
import argparse
import hashlib
import json
from pathlib import Path

EXACT_SHA = "267ef427337d2141736ad6ed5d9389722a6a1234dd590bb7d4ebf11a00616c0d"
EXACT_BYTES = 42393600
HELPER = "/opt/supra/bin/observe-supervisor"
FALSE_SAFETY = (
    "rawFirmwarePublished", "rootfsPublished", "modifiedRootfsPublished",
    "proprietaryBinaryModified", "stockFileReplaced", "physicalRouterContact",
    "routerMutationAuthorized", "externalNetworkRequiredForGuestExecution",
)

SAFE_STAGES = frozenset((
    "manifest", "download", "outer_extract", "root_extract",
    "root_select", "inventory", "overlay", "qemu_setup",
    "guest_run", "unknown",
))
SAFE_REASONS = frozenset((
    "FileNotFoundError", "PermissionError", "TimeoutExpired",
    "CalledProcessError", "HTTPError", "URLError", "ValueError",
    "OSError", "RuntimeError", "TypeError", "KeyError",
    "FirmwareHTTPNotFound", "FirmwareHTTPFailure", "FirmwareTransportFailure",
    "FirmwareSizeMismatch", "FirmwareDigestMismatch", "FirmwareInputUnavailable",
    "FirmwareInputRejected",
    "OracleMismatch", "Other",
))

SOURCE_CLASSES = frozenset(("UNDECLARED", "THIRD_PARTY_ARCHIVE_CANDIDATE"))


def source_status(source_class):
    if source_class not in SOURCE_CLASSES:
        raise AdmissionError("invalid source class")
    return {"sourceClass": source_class, "vendorSourceProvenance": "NOT_ESTABLISHED",
            "sourceAcceptedForProduct": False}


class AdmissionError(ValueError):
    pass

def project(r, source_sha, source_class="UNDECLARED"):
    if not isinstance(r, dict):
        raise AdmissionError("receipt must be an object")
    if not isinstance(source_sha, str) or len(source_sha) != 40 or any(c not in "0123456789abcdef" for c in source_sha):
        raise AdmissionError("source must be a lowercase full commit SHA")
    if r.get("schemaVersion") != 1 or r.get("experiment") != "fritz-instrumented-overlay-m1/v1":
        raise AdmissionError("unknown experiment/schema")
    if r.get("classification") != "M1_OBSERVABILITY_OVERLAY_PASS" or r.get("oracleSatisfied") is not True:
        raise AdmissionError("experiment is not qualified")
    stock, overlay, execution, safety, disposal = (r.get(k) for k in ("stockTarget", "overlay", "execution", "safety", "disposal"))
    if not all(isinstance(x, dict) for x in (stock, overlay, execution, safety, disposal)):
        raise AdmissionError("missing receipt structure")
    if (stock.get("expectedSha256"), stock.get("observedSha256"),
        stock.get("expectedBytes"), stock.get("observedBytes")) != (EXACT_SHA, EXACT_SHA, EXACT_BYTES, EXACT_BYTES):
        raise AdmissionError("firmware identity mismatch")
    if not all(safety.get(k) is False for k in FALSE_SAFETY):
        raise AdmissionError("unsafe or unobserved safety assertion")
    if (overlay.get("changedPaths") != [HELPER] or
        overlay.get("allDestinationsAbsentInStock") is not True or
        overlay.get("stockFilesReplaced") is not False or
        overlay.get("stockSemanticsExpectedToChange") is not False):
        raise AdmissionError("overlay mutation boundary violated")
    if (execution.get("guestPath") != HELPER or
        execution.get("cpuProfile") != "24KEc" or
        execution.get("exitCode") != 0 or
        execution.get("safeResultValidated") is not True):
        raise AdmissionError("guest execution unqualified")
    parsed = execution.get("parsedSafeResult")
    if (not isinstance(parsed, dict) or parsed.get("schemaVersion") != 1 or
        parsed.get("helper") != "fritz-observe-supervisor/v1" or
        type(parsed.get("supervisorControlSocket")) is not bool):
        raise AdmissionError("invalid result shape")
    if disposal.get("derivedRootDurable") is not False or disposal.get("cleanupByEphemeralRunner") is not True:
        raise AdmissionError("disposal boundary not asserted")
    manifest_sha = overlay.get("manifestSha256")
    if not isinstance(manifest_sha, str) or len(manifest_sha) != 64 or any(c not in "0123456789abcdef" for c in manifest_sha):
        raise AdmissionError("unbound overlay manifest")
    identity = f"{source_sha}:{EXACT_SHA}:{manifest_sha}:{HELPER}"
    return {
        "schema": "fritz.cre.consumer-evidence/1",
        "subject": {"kind": "extracted-fritz-userspace", "model": "FRITZ!Box 7590",
                    "fritzOs": "8.25", "firmwareSha256": EXACT_SHA},
        "sourceCommit": source_sha,
        "sourceAcquisition": source_status(source_class),
        "experiment": "fritz-instrumented-overlay-m1/v1",
        "operationId": hashlib.sha256(identity.encode("ascii")).hexdigest(),
        "observer": {"producer": "fritz-m1-harness", "class": "environment-observed",
                     "scope": "QEMU userspace helper result, not native full system"},
        "observation": {"supervisorControlSocket": parsed["supervisorControlSocket"],
                        "cpuProfile": "24KEc", "guestExitCode": 0},
        "overlayManifestSha256": manifest_sha,
        "assessment": {"harnessOracle": "PASS", "independentPhysicalValidation": "NOT_RUN",
                       "nativeCRELiveSession": "NOT_CONNECTED", "routerMutationAuthority": "NONE",
                       "stockServiceExecution": "NOT_ESTABLISHED"},
    }

def project_failure(r, source_sha, source_class="UNDECLARED"):
    """Publish a fixed-schema negative receipt; do not copy untrusted fields."""
    if not isinstance(source_sha, str) or len(source_sha) != 40 or any(
        c not in "0123456789abcdef" for c in source_sha
    ):
        raise AdmissionError("invalid source identity")
    if not isinstance(r, dict) or r.get("schemaVersion") != 1 or (
        r.get("experiment") != "fritz-instrumented-overlay-m1/v1"
    ):
        raise AdmissionError("invalid negative receipt")
    if r.get("classification") not in ("HARNESS_FAILURE", "M1_OVERLAY_ORACLE_FAILURE"):
        raise AdmissionError("unknown or positive classification")
    if r.get("oracleSatisfied") is not False:
        raise AdmissionError("negative receipt must deny qualification")
    if not isinstance(r.get("safety"), dict) or not all(
        r["safety"].get(k) is False for k in FALSE_SAFETY
    ):
        raise AdmissionError("missing or unsafe negative assertions")
    failure = r.get("failure")
    if not isinstance(failure, dict):
        raise AdmissionError("missing failure stage")
    stage, reason = failure.get("stage"), failure.get("reason")
    if stage not in SAFE_STAGES or reason not in SAFE_REASONS:
        raise AdmissionError("unallowlisted negative classification")
    if r["classification"] == "M1_OVERLAY_ORACLE_FAILURE" and (
        stage not in ("guest_run", "overlay") or reason != "OracleMismatch"
    ):
        raise AdmissionError("inconsistent oracle failure")
    return {
        "schema": "fritz.cre.consumer-evidence/1",
        "sourceCommit": source_sha,
        "sourceAcquisition": source_status(source_class),
        "subject": {"kind": "pinned-firmware-target", "model": "FRITZ!Box 7590",
                    "fritzOs": "8.25", "expectedFirmwareSha256": EXACT_SHA},
        "experiment": "fritz-instrumented-overlay-m1/v1",
        "observer": {"producer": "fritz-m1-harness", "class": "harness-reported",
                     "scope": "bounded failure classification only"},
        "failure": {"stage": stage, "reason": reason},
        "assessment": {"harnessOracle": "FAIL", "independentPhysicalValidation": "NOT_RUN",
                       "nativeCRELiveSession": "NOT_CONNECTED",
                       "routerMutationAuthority": "NONE",
                       "stockServiceExecution": "NOT_ESTABLISHED"},
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--producer-rc", required=True, type=int)
    parser.add_argument("--source-class", required=True, choices=sorted(SOURCE_CLASSES))
    args = parser.parse_args()
    if args.producer_rc < 0 or args.producer_rc > 255:
        parser.error("invalid producer exit code")
    inp = Path(args.input)
    if inp.stat().st_size > 1048576:
        parser.error("receipt exceeds 1 MiB")
    raw = json.loads(inp.read_text(encoding="utf-8"))
    if args.producer_rc == 0 and raw.get("oracleSatisfied") is True:
        receipt = project(raw, args.source_sha, args.source_class)
        result, rc = "PASS", 0
    else:
        receipt = project_failure(raw, args.source_sha, args.source_class)
        result, rc = "FAIL", 2
    Path(args.output).write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"schema": receipt["schema"], "result": result}))
    return rc

if __name__ == "__main__":
    raise SystemExit(main())
