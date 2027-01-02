#!/usr/bin/env python3
"""Strict source-neutral proof for two disposable OCI images and a real MIPS guest.

Does not attest QEMU/guest effects beyond observed exit, byte identity and marker.
No registry, credentials, physical machines, private source or raw logs accessed.
"""
import hashlib
import json
import pathlib
import re
import sys

EXPECTED_MARKER = b"CRE_QEMU_MIPS_O32_OK\n"
EXPECTED_NAMES = ("cre-oci-core-r0", "cre-qemu-user-r0")
HEX40 = re.compile(r"^[a-f0-9]{40}$")
HEX64 = re.compile(r"^[a-f0-9]{64}$")


class Refusal(ValueError):
    pass


def read_bytes(path, limit=4 * 1024 * 1024):
    p = pathlib.Path(path)
    if not p.is_file() or p.is_symlink() or p.stat().st_size > limit:
        raise Refusal("unavailable or unbounded file")
    return p.read_bytes()


def sha256_file(path):
    p = pathlib.Path(path)
    if not p.is_file() or p.is_symlink() or p.stat().st_size > 250 * 1024 * 1024:
        raise Refusal("archive missing or too large")
    h = hashlib.sha256()
    with p.open("rb") as handle:
        for data in iter(lambda: handle.read(65536), b""):
            h.update(data)
    return h.hexdigest(), p.stat().st_size


def bounded_image(img, name):
    if not isinstance(img, dict):
        raise Refusal("invalid image metadata")
    tags = img.get("RepoTags")
    if not isinstance(tags, list) or name + ":preview" not in tags:
        raise Refusal("unmatched image tag")
    obj = img.get("Id")
    cfg = img.get("Config")
    if (not isinstance(obj, str) or not obj.startswith("sha256:")
            or not HEX64.fullmatch(obj[7:]) or not isinstance(cfg, dict)
            or cfg.get("User") != "65532:65532"):
        raise Refusal("image identity or nonroot invariant failed")
    ep = cfg.get("Entrypoint")
    expected_ep = ["/usr/local/bin/cre-oci"] if name == EXPECTED_NAMES[0] else ["/usr/bin/qemu-mips-static"]
    if ep != expected_ep:
        raise Refusal("image entrypoint mismatch")
    size = img.get("Size")
    if type(size) is not int or size <= 0 or size > 120 * 1024 * 1024:
        raise Refusal("image size exceeds R0 bound")
    labels = cfg.get("Labels") or {}
    if labels.get("org.opencontainers.image.source") != "https://github.com/SemperSupra/agent-dispatch":
        raise Refusal("source label missing")
    return {"id": obj, "bytes": size, "user": cfg["User"], "entrypoint": ep}


def produce(work, source_sha, run_id):
    w = pathlib.Path(work)
    if not HEX40.fullmatch(source_sha):
        raise Refusal("source commit must be exact SHA")
    if not run_id or len(run_id) > 40 or not run_id.replace("-", "").isalnum():
        raise Refusal("invalid workflow run identity")
    core = json.loads(read_bytes(w / "core.json"))
    replayed = json.loads(read_bytes(w / "replayed-core.json"))
    if core != replayed or core.get("schema") != "cre.oci.capabilities/1" or core.get("effects") != "NONE":
        raise Refusal("core native/reloaded projection mismatch")
    if core.get("native_cre_workspace") != "NOT_CONNECTED" or core.get("authorization") != "NO_TARGET_ACTUATION":
        raise Refusal("incorrect CRE capability claim")
    if read_bytes(w / "guest.stdout", 200) != EXPECTED_MARKER or read_bytes(w / "replayed-guest.stdout", 200) != EXPECTED_MARKER:
        raise Refusal("guest execution/reload marker mismatch")
    identity = json.loads(read_bytes(w / "guest-identity.json", 1000))
    if identity.get("schema") != "cre.oci.file-identity/1" or not HEX64.fullmatch(identity.get("sha256", "")):
        raise Refusal("guest identity unbound")
    if identity.get("bytes", 0) <= 0 or identity.get("kind") != "file-bytes-only-not-provenance":
        raise Refusal("guest provenance overclaim")
    bad = int(read_bytes(w / "bad-rc.txt", 40).decode().strip())
    old = int(read_bytes(w / "older-rc.txt", 40).decode().strip())
    if not (1 <= bad <= 255) or bad in (124, 137, 143) or not 0 <= old <= 255:
        raise Refusal("missing expected unsupported CPU rejection")
    if read_bytes(w / "owned-retirement-confirmed.txt", 5) != b"1\n":
        raise Refusal("provider inventory did not confirm workcell retirement")
    parsed = json.loads(read_bytes(w / "images.json", 256 * 1024))
    if not isinstance(parsed, list) or len(parsed) != 2:
        raise Refusal("wrong image inventory")
    inventory = {}
    for name in EXPECTED_NAMES:
        found = [i for i in parsed if name + ":preview" in (i.get("RepoTags") or [])]
        if len(found) != 1:
            raise Refusal("ambiguous image identity")
        inventory[name] = bounded_image(found[0], name)
        path = w / (name + ".tar.gz")
        digest, count = sha256_file(path)
        inventory[name]["dockerArchiveSha256"] = digest
        inventory[name]["dockerArchiveBytes"] = count
    return {
        "schema": "cre.oci.synthetic-qemu-qualification/1",
        "sourceCommit": source_sha,
        "workflowRunId": run_id,
        "observer": "public-hosted-docker-and-independent-receipt-check",
        "scope": "source-built synthetic Linux MIPS32r2/o32 user-mode guest",
        "nativeQemuExecution": "PASS",
        "containerExecution": "PASS",
        "dockerArchiveLoadReplay": "PASS",
        "positiveCpuProfile": "24KEc",
        "positiveMarker": "CRE_QEMU_MIPS_O32_OK",
        "unsupportedProfile": {"name": "definitely-not-a-real-cpu", "exitCode": bad, "outcome": "REJECTED"},
        "olderCpuProbe": {
            "name": "4Kc", "exitCode": old,
            "outcome": "TIMEOUT_OR_CLI_TERMINATION_NOT_GUEST_SIGILL_PROOF"
            if old in (124, 137, 143) else "OBSERVED_ONLY_NO_FIDELITY_INFERENCE",
        },
        "ownedContainerAbsentAfterCleanup": True,
        "guestFileIdentity": {"bytes": identity["bytes"], "sha256": identity["sha256"]},
        "images": inventory,
        "physicalRouterContact": False,
        "protectedFirmwarePresent": False,
        "actualCREWorkspaceConnected": False,
        "nativeKernelOrBoardEmulation": False,
        "physicalCPUIdentified": False,
        "trustedSandboxProved": False,
        "independentGuestPersistentEffectVerified": False,
        "hostKvmUsed": False,
        "ghcrPublication": "SEPARATE_GATE",
        "qualifiedClaim": "CONTAINER_AND_SOURCE_KNOWN_QEMU_USER_MIPS_GUEST_ONLY",
    }


def verify(data):
    if not isinstance(data, dict) or data.get("schema") != "cre.oci.synthetic-qemu-qualification/1":
        raise Refusal("unknown receipt schema")
    if not HEX40.fullmatch(data.get("sourceCommit", "")):
        raise Refusal("source pin absent")
    for name in EXPECTED_NAMES:
        entry = data.get("images", {}).get(name)
        if not isinstance(entry, dict) or not HEX64.fullmatch(entry.get("dockerArchiveSha256", "")):
            raise Refusal("archive identity missing")
        if entry.get("user") != "65532:65532":
            raise Refusal("root runtime not accepted")
    for name in ("containerExecution", "nativeQemuExecution", "dockerArchiveLoadReplay"):
        if data.get(name) != "PASS":
            raise Refusal("runtime qualification missing")
    if data.get("unsupportedProfile", {}).get("outcome") != "REJECTED":
        raise Refusal("negative CPU proof missing")
    for name in ("protectedFirmwarePresent", "actualCREWorkspaceConnected", "nativeKernelOrBoardEmulation",
                 "physicalCPUIdentified", "trustedSandboxProved", "independentGuestPersistentEffectVerified",
                 "hostKvmUsed", "physicalRouterContact"):
        if data.get(name) is not False:
            raise Refusal("unsupported scope claim")
    if data.get("ownedContainerAbsentAfterCleanup") is not True:
        raise Refusal("owned container absence not proven")
    if data.get("ghcrPublication") != "SEPARATE_GATE":
        raise Refusal("unverified registry publication")
    return {"schema": "cre.oci.verdict/1", "status": "PASS", "scope": data["qualifiedClaim"]}


def main(argv):
    if len(argv) == 4 and argv[0] == "make":
        item = produce(argv[1], argv[2], argv[3])
        pathlib.Path(argv[1], "receipt.json").write_text(
            json.dumps(item, sort_keys=True, indent=2) + "\n", encoding="utf-8"
        )
        print(json.dumps(verify(item), sort_keys=True))
        return 0
    if len(argv) == 2 and argv[0] == "verify":
        item = json.loads(read_bytes(argv[1], 64 * 1024))
        print(json.dumps(verify(item), sort_keys=True))
        return 0
    raise Refusal("expected make DIR SOURCE_SHA RUN_ID or verify RECEIPT")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (Refusal, OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print("CRE_OCI_FAIL_CLOSED: " + type(exc).__name__, file=sys.stderr)
        sys.exit(2)
