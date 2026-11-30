#!/usr/bin/env python3
"""Strict finite synthetic OCI body outcome; no provider lifecycle inferred from self-report."""
import json
import pathlib
import re
import sys

IMAGE = "ghcr.io/sempersupra/cre-oci-core@sha256:6a8d17a3690c00e36507cdd257d474de5ab6c0b8d566c02780a6e13516689c0d"
QEMU_IMAGE = "ghcr.io/sempersupra/cre-qemu-user@sha256:f5031870779da08d88b50fa2e7c42719e325825e846bf5ce28bbf8f3742731a0"
MIPS_MARKER = b"CRE_QEMU_MIPS_O32_OK\\n"
SHA40 = re.compile(r"^[a-f0-9]{40}$")
SHA64 = re.compile(r"^[a-f0-9]{64}$")


class Refusal(ValueError):
    pass


def read_json(path):
    p = pathlib.Path(path)
    if p.is_symlink() or not p.is_file() or p.stat().st_size > 1024 * 1024:
        raise Refusal("missing, unbounded or linked evidence")
    return json.loads(p.read_text(encoding="utf-8"))


def singleton(value):
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        raise Refusal("provider observation not one object")
    return value[0]


def inspect_constraints(body, owner, should_own):
    config, host = body.get("Config", {}), body.get("HostConfig", {})
    if not isinstance(config, dict) or not isinstance(host, dict):
        raise Refusal("provider config missing")
    label = config.get("Labels", {}).get("cre.oci.owner")
    expected = owner if should_own else "foreign-" + owner
    if (label != expected or config.get("User") != "65532:65532"
            or host.get("NetworkMode") != "none"
            or host.get("ReadonlyRootfs") is not True
            or host.get("CapDrop") != ["ALL"]
            or host.get("PidsLimit") != 64
            or host.get("Memory") != 128 * 1024 * 1024
            or "no-new-privileges" not in host.get("SecurityOpt", [])):
        raise Refusal("container policy/identity mismatch")
    cid = body.get("Id")
    if not isinstance(cid, str) or not SHA64.fullmatch(cid):
        raise Refusal("unbound container incarnation")
    return cid


def produce(work, source_sha, run_id, pull_class, refusal_rc, qemu_pull_class):
    w = pathlib.Path(work)
    if not SHA40.fullmatch(source_sha) or not str(run_id).isdigit() or len(str(run_id)) > 30:
        raise Refusal("source/run identity missing")
    if pull_class not in (
        "ANONYMOUS_PULL_PASS",
        "AUTHENTICATED_PULL_PASS_AFTER_ANONYMOUS_UNAVAILABLE",
    ) or refusal_rc != 13:
        raise Refusal("GHCR pull or foreign-refusal unqualified")
    image = singleton(read_json(w / "image.json"))
    if IMAGE not in (image.get("RepoDigests") or []):
        raise Refusal("GHCR exact digest missing")
    if image.get("Config", {}).get("User") != "65532:65532":
        raise Refusal("root image")
    owner = "cre-oci-body-" + str(run_id)
    ours = singleton(read_json(w / "owned-after.json"))
    before = singleton(read_json(w / "foreign-before.json"))
    after = singleton(read_json(w / "foreign-after.json"))
    owned_id = inspect_constraints(ours, owner, True)
    foreign_id = inspect_constraints(before, owner, False)
    foreign_later = inspect_constraints(after, owner, False)
    if owned_id == foreign_id or foreign_id != foreign_later:
        raise Refusal("foreign identity changed or aliased")
    state = ours.get("State", {})
    if not isinstance(state, dict) or state.get("Status") != "exited" or (
        state.get("ExitCode") != 0 or state.get("OOMKilled") is not False
    ):
        raise Refusal("body did not exit normally")
    if after.get("State", {}).get("Status") != "created":
        raise Refusal("foreign body changed")
    if qemu_pull_class not in (
        "ANONYMOUS_PULL_PASS", "AUTHENTICATED_PULL_PASS_AFTER_ANONYMOUS_UNAVAILABLE",
    ):
        raise Refusal("QEMU image source not qualified")
    qi = singleton(read_json(w / "qemu-image.json"))
    qb = singleton(read_json(w / "qemu-after.json"))
    if QEMU_IMAGE not in (qi.get("RepoDigests") or []) or qi.get("Id") != qb.get("Image"):
        raise Refusal("QEMU immutable digest/container image mismatch")
    if not SHA64.fullmatch(qb.get("Id", "")) or qb["Id"] in (owned_id, foreign_id):
        raise Refusal("QEMU body identity missing or reused")
    qhost = qb.get("HostConfig", {})
    if (qb.get("Config", {}).get("User") != "65532:65532"
        or qhost.get("NetworkMode") != "none"
        or qhost.get("ReadonlyRootfs") is not True
        or qhost.get("CapDrop") != ["ALL"]
        or qhost.get("PidsLimit") != 64 or qhost.get("Memory") != 256 * 1024 * 1024
        or "no-new-privileges" not in qhost.get("SecurityOpt", [])
        or qb.get("Config", {}).get("Labels", {}).get("cre.oci.owner") != owner):
        raise Refusal("QEMU container escaped restrictive profile")
    qstate = qb.get("State", {})
    if (qstate.get("Status") != "exited" or qstate.get("ExitCode") != 0
        or qstate.get("OOMKilled") is not False):
        raise Refusal("QEMU guest process outcome not qualified")
    if (w / "qemu-body.stdout").read_bytes() != MIPS_MARKER:
        raise Refusal("actual MIPS guest output differs")
    output = read_json(w / "body.json")
    if (output.get("schema") != "cre.oci.capabilities/1"
        or output.get("effects") != "NONE"
        or output.get("native_cre_workspace") != "NOT_CONNECTED"
        or output.get("authorization") != "NO_TARGET_ACTUATION"):
        raise Refusal("body output malformed/overclaiming")
    return {
        "schema": "cre.oci.monitored-body-synthetic/1",
        "sourceCommit": source_sha,
        "workflowRunId": str(run_id),
        "imageRef": IMAGE,
        "qemuImageRef": QEMU_IMAGE,
        "qemuGhcrPullClass": qemu_pull_class,
        "qemuBodyId": qb["Id"],
        "qemuGuestExecution": "NATIVE_MIPS32R2_USERMODE_EXIT_0",
        "qemuContainerAbsentAfterProviderInventory": True,
        "qemuNotPhysicalCPUProof": True,
        "ghcrPullClass": pull_class,
        "provider": "github-hosted-docker",
        "actor": "NOT_A_REAL_REASONING_AGENT",
        "bodyId": owned_id,
        "foreignBodyId": foreign_id,
        "execution": "EXTERNAL_PROVIDER_EXIT_0",
        "requestedEffects": "READ_ONLY_DESCRIBE",
        "observedEffects": "SYNTHETIC_DESCRIBE_OUTPUT",
        "independentTargetEffectValidation": "NOT_APPLICABLE",
        "ownedContainerAbsentAfterProviderInventory": True,
        "foreignContainerPreserved": True,
        "foreignRetirementRefused": True,
        "containerIdentityExact": True,
        "bodyRemovalIsDescendantAbsenceProof": False,
        "fullCREEmbodimentConnected": False,
        "runtimeCredentialOrLease": "NOT_BOUND",
        "hostileCodeContainmentVerified": False,
        "physicalDeviceContact": False,
        "retirementScope": "EXACT_OWNED_DOCKER_CONTAINER_ONLY",
        "scope": "public source-neutral finite Docker body with external provider evidence",
    }


def verify(r):
    if not isinstance(r, dict) or r.get("schema") != "cre.oci.monitored-body-synthetic/1":
        raise Refusal("unknown receipt")
    if not SHA40.fullmatch(r.get("sourceCommit", "")) or r.get("imageRef") != IMAGE:
        raise Refusal("source/immutable image identity missing")
    if r.get("qemuImageRef") != QEMU_IMAGE or r.get("qemuGuestExecution") != "NATIVE_MIPS32R2_USERMODE_EXIT_0":
        raise Refusal("QEMU exact image and guest proof absent")
    if not SHA64.fullmatch(r.get("qemuBodyId", "")):
        raise Refusal("QEMU body ID missing")
    if r.get("qemuContainerAbsentAfterProviderInventory") is not True or r.get("qemuNotPhysicalCPUProof") is not True:
        raise Refusal("QEMU retirement/identity overclaim")
    if r.get("qemuGhcrPullClass") not in (
        "ANONYMOUS_PULL_PASS", "AUTHENTICATED_PULL_PASS_AFTER_ANONYMOUS_UNAVAILABLE",
    ):
        raise Refusal("QEMU GHCR access missing")
    if r.get("ghcrPullClass") not in (
        "ANONYMOUS_PULL_PASS", "AUTHENTICATED_PULL_PASS_AFTER_ANONYMOUS_UNAVAILABLE",
    ):
        raise Refusal("unverified GHCR pull")
    if (r.get("execution") != "EXTERNAL_PROVIDER_EXIT_0" or
        r.get("retirementScope") != "EXACT_OWNED_DOCKER_CONTAINER_ONLY" or
        r.get("runtimeCredentialOrLease") != "NOT_BOUND"):
        raise Refusal("invalid body outcome")
    for name in ("bodyId", "foreignBodyId"):
        if not SHA64.fullmatch(r.get(name, "")):
            raise Refusal("body/provider ID malformed")
    if r["bodyId"] == r["foreignBodyId"]:
        raise Refusal("same body identity")
    for name in ("ownedContainerAbsentAfterProviderInventory",
                 "foreignContainerPreserved", "foreignRetirementRefused", "containerIdentityExact"):
        if r.get(name) is not True:
            raise Refusal("body scope or retirement unproven")
    for name in ("bodyRemovalIsDescendantAbsenceProof", "fullCREEmbodimentConnected",
                 "hostileCodeContainmentVerified", "physicalDeviceContact"):
        if r.get(name) is not False:
            raise Refusal("unsafe capability or containment claim")
    return {"schema": "cre.oci.monitored-body-verdict/1",
            "status": "PASS", "scope": r["retirementScope"]}


def main(args):
    if len(args) == 7 and args[0] == "make":
        item = produce(args[1], args[2], args[3], args[4], int(args[5]), args[6])
        pathlib.Path(args[1], "receipt.json").write_text(
            json.dumps(item, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(verify(item), sort_keys=True))
        return 0
    if len(args) == 2 and args[0] == "verify":
        print(json.dumps(verify(read_json(args[1])), sort_keys=True))
        return 0
    raise Refusal("expected make or verify")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (Refusal, OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as e:
        print("CRE_GHCR_BODY_REFUSED_" + type(e).__name__, file=sys.stderr)
        sys.exit(2)
