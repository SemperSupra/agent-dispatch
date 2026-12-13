#!/usr/bin/env python3
"""Public-source-known executable census and independent QEMU E1 control.

Read exact AVM 7590/8.25 bytes ephemerally, never publish original bytes,
paths discovered from the target, arbitrary strings, output, or firmware.
The two names are public Freetz-NG component names, not an inferred AVM
protocol, member identity, or a proposed control-plane implementation.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path

_BASE = Path(__file__).with_name("fritz_qemu_user_probe.py")
_SPEC = importlib.util.spec_from_file_location("fritz_qemu_user_probe", _BASE)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError("approved E0/E1 helper not found")
base = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(base)

SCHEMA = "cre.public.fritz-e2-documented-binary-census/v1"
NAMES = {"meshd": "meshDaemon", "meshd_config": "meshConfigurationHelper"}
MAX_MATCHES = 32

EXPECTED_BYTES = 42393600
EXPECTED_SHA256 = "267ef427337d2141736ad6ed5d9389722a6a1234dd590bb7d4ebf11a00616c0d"
PUBLIC_INPUTS = {
    "official-vendor": "https://download.avm.de/fritzbox/fritzbox-7590/deutschland/fritz.os/FRITZ.Box_7590-08.25.image",
    "historical-exact-candidate": "https://avm.ottertel.de/fritzbox/fritzbox-7590/deutschland/fritz.os/FRITZ.Box_7590-08.25.image",
}


def source_binding(args: argparse.Namespace) -> None:
    """Refuse undeclared source transitions before any download or unpacking."""
    if (args.source_class not in PUBLIC_INPUTS
            or args.firmware_url != PUBLIC_INPUTS[args.source_class]
            or args.expected_size != EXPECTED_BYTES
            or args.expected_sha256.lower() != EXPECTED_SHA256):
        raise ValueError("unadmitted source binding")



def candidate_census(root: Path) -> dict:
    """Identify exact public-name files without emitting recovered paths/bytes."""
    counts = {
        label: {"regularFiles": 0, "elf32BigEndianMips": 0,
                "otherElf": 0, "notElf": 0}
        for label in NAMES.values()
    }
    total = 0
    for path in base.regular_files(root):
        label = NAMES.get(path.name)
        if label is None:
            continue
        total += 1
        if total > MAX_MATCHES:
            raise ValueError("fixed candidate budget exceeded")
        row = counts[label]
        row["regularFiles"] += 1
        header = base.parse_elf_header(path)
        if header is None:
            row["notElf"] += 1
        elif (header["class"] == "ELF32" and header["endian"] == "big"
              and header["machineName"] == "MIPS"):
            row["elf32BigEndianMips"] += 1
        else:
            row["otherElf"] += 1
    return {
        "documentedPublicNamesOnly": True,
        "publicNameCount": len(NAMES),
        "matchedRegularFiles": total,
        "categories": counts,
        "nameMatchIsNotExecutionProof": True,
        "nameMatchIsNotMeshMembershipProof": True,
    }


def run_probe(args: argparse.Namespace) -> dict:
    source_binding(args)
    work = Path(args.work_dir).resolve()
    firmware = work / "original" / "firmware.image"
    payload, roots, scratch = (work / "payload", work / "roots", work / "scratch")
    for path in (firmware.parent, payload, roots, scratch):
        path.mkdir(parents=True, exist_ok=True)
    observed = base.download_exact(
        args.firmware_url, firmware,
        expected_size=args.expected_size,
        expected_sha256=args.expected_sha256,
    )
    base.extract_outer(firmware, payload)
    selected = base.select_root(base.extract_squashfs_roots(payload, roots, scratch))
    report = {
        "schema": SCHEMA,
        "mode": args.mode,
        "target": {
            "sourceClass": args.source_class,
            "acceptedForProductSource": False,
            "expectedBytes": args.expected_size,
            "expectedSha256": args.expected_sha256.lower(),
            "observedBytes": observed["bytes"],
            "observedSha256": observed["sha256"],
            "exactOriginalVerified": observed["bytes"] == args.expected_size
                and observed["sha256"].lower() == args.expected_sha256.lower(),
        },
        "candidates": None,
        "qemuControl": None,
        "safety": {
            "source": args.source_class,
            "historicalCandidateNotPromoted": True,
            "rawFirmwarePublished": False,
            "rootfsPublished": False,
            "binaryPayloadPublished": False,
            "rawBinaryStringsPublished": False,
            "recoveredPathsPublished": False,
            "privateInputsUsed": False,
            "physicalRouterContact": False,
            "routerMutationAuthorized": False,
            "nativeMeshMembershipInferred": False,
            "originalMeshDaemonExecuted": False,
            "proprietaryMeshProtocolRecovered": False,
        },
        "claimCeiling": "EXACT_ORIGINAL_SOURCE_CENSUS_OR_HARMLESS_QEMU_CONTROL_ONLY",
    }
    if not report["target"]["exactOriginalVerified"]:
        raise ValueError("original identity failure")
    if args.mode == "census":
        report["candidates"] = candidate_census(selected)
        report["classification"] = "PUBLIC_NAME_CENSUS_COMPLETED"
        report["oracleSatisfied"] = True
    else:
        candidate, argv, header = base.select_harmless_candidate(selected)
        if header["machineName"] != "MIPS":
            raise ValueError("native control has wrong architecture")
        base.normalize_guest_absolute_symlinks(selected)
        executed = base.execute_candidate(selected, candidate, argv, header)
        report["qemuControl"] = {
            "shippedMipsExecutable": True,
            "emulator": executed["qemu"],
            "oracleSatisfied": executed["oracleSatisfied"],
            "cpuModel": executed["selectedCpuModel"],
            "exitCode": executed["exitCode"],
            "attemptCount": len(executed["attempts"]),
        }
        report["classification"] = (
            "HARMLESS_SHIPPED_MIPS_QEMU_CONTROL_PASS"
            if executed["oracleSatisfied"] else "HARMLESS_SHIPPED_MIPS_QEMU_CONTROL_FAILED"
        )
        report["oracleSatisfied"] = bool(executed["oracleSatisfied"])
    return report


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--firmware-url", required=True)
    p.add_argument("--source-class", choices=tuple(PUBLIC_INPUTS), required=True)
    p.add_argument("--expected-size", required=True, type=int)
    p.add_argument("--expected-sha256", required=True)
    p.add_argument("--work-dir", required=True)
    p.add_argument("--receipt", required=True)
    p.add_argument("--mode", required=True, choices=("census", "qemu-control"))
    args = p.parse_args(argv)
    dest = Path(args.receipt)
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        record = run_probe(args)
        code = 0 if record["oracleSatisfied"] else 2
    except Exception as exc:
        # Never publish an exception message containing firmware-owned text.
        record = {
            "schema": SCHEMA, "mode": args.mode, "sourceClass": args.source_class,
            "oracleSatisfied": False,
            "classification": "HARNESS_OR_SOURCE_FAILURE",
            "failureClass": type(exc).__name__,
            "safety": {"rawFirmwarePublished": False,
                       "rootfsPublished": False,
                       "binaryPayloadPublished": False,
                       "physicalRouterContact": False,
                       "routerMutationAuthorized": False},
            "claimCeiling": "NONE",
        }
        code = 3
    with dest.open("x", encoding="utf-8") as fp:
        json.dump(record, fp, indent=2, sort_keys=True)
        fp.write("\n")
    print(json.dumps({"classification": record["classification"],
                      "oracleSatisfied": record["oracleSatisfied"]}, sort_keys=True))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
