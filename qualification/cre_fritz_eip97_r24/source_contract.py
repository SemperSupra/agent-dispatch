#!/usr/bin/env python3
"""Source-fingerprinted, metadata-only census of official AVM EIP97 donor files.

Only numeric macro names/values and bounded structural counts leave the job.
Never retain original source bodies, stripped firmware, or private DT addresses.
"""
import argparse
import hashlib
import json
from pathlib import PurePosixPath, Path
import re
import tarfile

SOURCE_SIZE = 633140613
SOURCE_SHA256 = "61e0969cf2c5e4fc3942eeb8da765115f1612fdf11c563428f54f2cfe45bf9dc"
SOURCES = {
    "sources/eip97/eip97-regs.h":
        ("4f68a8fb76f9910accff758be8423f03e53a32535872508b7bcba8510bc3f432", 6730),
    "sources/eip97/eip97-platform.c":
        ("30c18f627dd617975113225acd8ab8aa17b5d849b92904bb5375362406bd6f91", 31861),
}
MAX_EXPANDED = 8 * 1024 * 1024 * 1024
MAX_ENTRIES = 1000000
INTERESTING = re.compile(r"reg|offset|base|version|id|ctrl|status|irq|int|ring|dma|eip", re.I)
MACRO = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+([^\n]+)", re.M)
LITERAL = re.compile(r"^\(?\s*(0x[0-9a-fA-F]+|[0-9]+)\s*[uUlL]*\s*\)?$")
MAX_MACROS = 256

class Refusal(ValueError):
    pass

def need(ok, msg):
    if not ok:
        raise Refusal(msg)

def hash_bytes(b):
    return hashlib.sha256(b).hexdigest()

def parse_header(data):
    # Refuse secret-like/high-entropy text *publication*: no source text leaves.
    text = data.decode("utf-8", errors="replace")
    all_names = []
    candidates = []
    for name, expression in MACRO.findall(text):
        all_names.append(name)
        expression = expression.split("//", 1)[0].split("/*", 1)[0].strip()
        match = LITERAL.fullmatch(expression)
        if match and INTERESTING.search(name):
            value = int(match.group(1), 0)
            if value <= 0xffffffff:
                candidates.append({"name": name, "numericValue": value})
    # No arbitrary text, source line, or macro expression in the output.
    candidates.sort(key=lambda x: x["name"])
    return {
        "macroDeclarations": len(all_names),
        "numericCandidateCount": len(candidates),
        "numericCandidates": candidates[:MAX_MACROS],
        "candidateListTruncated": len(candidates) > MAX_MACROS,
        "offsetSemanticsVerified": False,
    }

def parse_platform(data):
    text = data.decode("utf-8", errors="replace")
    # Counts only. Do not infer symbol names, ABI or program behavior.
    return {
        "ioremapReferences": len(re.findall(r"\bioremap(?:_nocache)?\s*\(", text)),
        "irqRequests": len(re.findall(r"\b(?:request_irq|devm_request_irq)\s*\(", text)),
        "clockGateReferences": len(re.findall(r"\b(?:clk_prepare_enable|clk_enable|clk_disable)\s*\(", text)),
        "dmaApiReferences": len(re.findall(r"\b(?:dma_alloc_coherent|dma_map_single|dma_unmap_single)\s*\(", text)),
        "sourceBinaryABIConfirmed": False,
    }

def consume_members(archive):
    found = {}
    count = expanded = 0
    # Streaming original public archive; limits checked before member reads.
    with tarfile.open(archive, mode="r|gz") as tar:
        for member in tar:
            count += 1
            expanded += member.size
            need(count <= MAX_ENTRIES and expanded <= MAX_EXPANDED, "ARCHIVE_BUDGET")
            path = PurePosixPath(member.name)
            need(not path.is_absolute() and ".." not in path.parts, "UNSAFE_MEMBER_PATH")
            key = member.name.removeprefix("./")
            if key not in SOURCES:
                continue
            need(member.isfile() and key not in found, "DUPLICATE_OR_NONREGULAR_SOURCE")
            expected_sha, expected_size = SOURCES[key]
            need(member.size == expected_size, "EXACT_SOURCE_SIZE_MISMATCH")
            with tar.extractfile(member) as fp:
                raw = fp.read(expected_size + 1)
            need(len(raw) == expected_size and hash_bytes(raw) == expected_sha,
                 "EXACT_SOURCE_HASH_MISMATCH")
            found[key] = raw
    need(set(found) == set(SOURCES), "EXPECTED_SOURCE_MISSING")
    return found, count

def inspect(archive, source_revision):
    need(re.fullmatch(r"[0-9a-f]{40}", source_revision) is not None, "SOURCE_REVISION")
    need(archive.is_file() and not archive.is_symlink(), "SOURCE_NOT_FILE")
    need(archive.stat().st_size == SOURCE_SIZE, "ARCHIVE_SIZE")
    with archive.open("rb") as fp:
        digest = hashlib.file_digest(fp, "sha256").hexdigest()
    need(digest == SOURCE_SHA256, "ARCHIVE_DIGEST")
    blobs, count = consume_members(archive)
    header_path, platform_path = SOURCES
    return {
        "schema": "cre.fritz.eip97-source-contract/v1",
        "status": "F0_EXACT_VENDOR_SOURCE_METADATA",
        "archiveSha256": digest,
        "archiveBytes": SOURCE_SIZE,
        "archiveMembersScanned": count,
        "sourceRevision": source_revision,
        "sourceFiles": {p: {"sha256": SOURCES[p][0], "bytes": SOURCES[p][1]}
                         for p in sorted(SOURCES)},
        "header": parse_header(blobs[header_path]),
        "platform": parse_platform(blobs[platform_path]),
        "nativeQemuQualified": False,
        "stockDriverBinaryMatched": False,
        "realFirmwareExecuted": False,
        "sourceBodyPublished": False,
        "physicalSiliconParity": False,
        "actuatorAuthority": "NONE",
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("source_revision")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        result = inspect(args.archive, args.source_revision)
    except (Refusal, OSError, tarfile.TarError) as error:
        result = {
            "schema": "cre.fritz.eip97-source-contract/v1",
            "status": "NOT_QUALIFIED",
            "failureClass": type(error).__name__,
            "nativeQemuQualified": False,
            "actuatorAuthority": "NONE",
        }
        rc = 2
    else:
        rc = 0
    with args.output.open("x", encoding="utf-8") as fp:
        json.dump(result, fp, sort_keys=True, indent=2)
        fp.write("\n")
    print(result["status"])
    return rc

if __name__ == "__main__":
    raise SystemExit(main())
