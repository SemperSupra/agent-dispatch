"""Publish the managed runtime witness in the existing receipt artifact role."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re

import browserparity_artifact_export as export
from browserparity_release_outputs import MANAGED_RECEIPT
import browserparity_runtime_stage as runtime
import verify_browserparity_stream as stream
import verify_gha_typed_receipt as receipt


SCHEMA = "browserparity-runtime-witness/v1"
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,95}")
_OCI_HASH = re.compile(r"sha256:[0-9a-f]{64}")
_ENGINE_VERSION = re.compile(r"([A-Za-z0-9][A-Za-z0-9.+_-]{0,95}) 1\.([0-9]{2})")
_IMAGE_METADATA = ('{"id":{{json .Id}},"os":{{json .Os}},"architecture":{{json .Architecture}},'
                   '"repo_digests":{{json .RepoDigests}},"layers":{{json .RootFS.Layers}}}')


def _reviewed_oci(lock, *, image_reference, image_digest, platform_digest):
    oci = lock["oci"]
    expected_layers = oci["rootfs_diff_ids"]
    stream.require(oci["index_sha256"] == image_digest and oci["linux_amd64_manifest_sha256"] == platform_digest
                   and image_reference == oci["repository"] + "@" + image_digest
                   and _OCI_HASH.fullmatch(oci["config_sha256"])
                   and isinstance(expected_layers, list) and len(expected_layers) == 7
                   and all(isinstance(item, str) and _OCI_HASH.fullmatch(item) for item in expected_layers),
                   "BROWSER_WITNESS_IMAGE_LOCK_DENIED")
    return oci


def _engine_version(engine):
    version = engine.run("version", "--format", "{{.Server.Version}} {{.Server.APIVersion}}", limit=256)
    observed_api = _ENGINE_VERSION.fullmatch(version.decode("ascii").strip())
    stream.require(observed_api is not None and int(observed_api[2]) >= 48, "BROWSER_WITNESS_DOCKER_VERSION_DENIED")
    return observed_api[1], int(observed_api[2])


def check_host_lock(engine, lock, *, image_reference, image_digest, platform_digest):
    """Return observed Docker version and the verified native container image ID."""
    oci = _reviewed_oci(lock, image_reference=image_reference, image_digest=image_digest, platform_digest=platform_digest)
    version, api_minor = _engine_version(engine)
    def inspect(*args):
        image = stream.parse(engine.run("image", "inspect", *args, "--format", _IMAGE_METADATA,
                                        image_reference, limit=4096))
        stream.require(isinstance(image, dict) and image.get("os") == "linux" and image.get("architecture") == "amd64"
                       and isinstance(image.get("repo_digests"), list) and image_reference in image["repo_digests"],
                       "BROWSER_WITNESS_IMAGE_IDENTITY_DENIED")
        stream.require(image.get("layers") == oci["rootfs_diff_ids"], "BROWSER_WITNESS_IMAGE_LAYERS_DENIED")
        return image.get("id")

    image_id = inspect()
    # A classic store names the platform image by its independently locked
    # config digest. An indexed store must also expose the selected child.
    if image_id != oci["config_sha256"]:
        stream.require(image_id == image_digest and api_minor >= 49, "BROWSER_WITNESS_IMAGE_IDENTITY_DENIED")
        stream.require(inspect("--platform", "linux/amd64") == platform_digest, "BROWSER_WITNESS_IMAGE_PLATFORM_DENIED")
    return version, image_id


def populate_reviewed_oci(engine, lock, *, image_reference, image_digest, platform_digest):
    """Issue one bounded public-registry acquisition after protected approval."""
    _reviewed_oci(lock, image_reference=image_reference, image_digest=image_digest, platform_digest=platform_digest)
    version_before, _ = _engine_version(engine)
    engine.run("image", "pull", "--quiet", "--platform", "linux/amd64", image_reference, timeout=100, limit=4096)
    observed = check_host_lock(engine, lock, image_reference=image_reference, image_digest=image_digest,
                               platform_digest=platform_digest)
    stream.require(observed[0] == version_before, "BROWSER_WITNESS_DOCKER_VERSION_CHANGED")
    return observed


def bind_runner_image(env):
    os_id, version = env.get("ImageOS", ""), env.get("ImageVersion", "")
    kernel = os.uname().release
    stream.require(os_id == "ubuntu24" and _TOKEN.fullmatch(version) and _TOKEN.fullmatch(kernel),
                   "BROWSER_WITNESS_RUNNER_IMAGE_DENIED")
    return {"runner_image_os": os_id, "runner_image_version": version, "kernel_release": kernel}


def write_managed_receipt(
    outputs, *, source_sha, assignment_sha256, run_id, image_digest, platform_digest, stage_manifest_sha256,
    inventory_sha256, runner_image, docker_server_version, worker_result, uid, gid,
):
    """Install exact receipt and observed runtime bytes after supervisor retirement."""
    capture = Path(outputs["capture_path"])
    original = Path(outputs["receipt_path"])
    receipt_bytes = export._read_capture_member(original, uid, receipt.MAX_RECEIPT)
    stream_bytes = export._read_capture_member(capture / "stream.jsonl", uid, stream.MAX_STREAM)
    witness = {
        "schema": SCHEMA, "source_sha": source_sha, "assignment_sha256": assignment_sha256,
        "run_id": int(run_id), "run_attempt": 1,
        "receipt_sha256": hashlib.sha256(receipt_bytes).hexdigest(),
        "browser_stream_sha256": hashlib.sha256(stream_bytes).hexdigest(),
        "oci_image_digest": image_digest, "oci_platform_digest": platform_digest,
        "stage_manifest_sha256": stage_manifest_sha256, "stage_inventory_sha256": inventory_sha256,
        "seccomp_sha256": runtime.SECCOMP_SHA256, "uid": uid, "gid": gid, "loopback_only": True,
        "renderer_verified": True, "browser_filters": worker_result["browser_filters"],
        "renderer_filters": worker_result["renderer_filters"], "worker_exit_code": 0, "worker_retired": True,
        "docker_server_version": docker_server_version,
        "runner_image_os": runner_image["runner_image_os"], "runner_image_version": runner_image["runner_image_version"],
        "kernel_release": runner_image["kernel_release"],
    }
    encoded = (json.dumps(witness, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
               + "\n").encode("ascii")
    stream.require(len(encoded) <= 4096, "BROWSER_WITNESS_BYTES_DENIED")
    bundle = original.parent / MANAGED_RECEIPT
    bundle.mkdir(mode=0o700, exist_ok=False)
    export._write_receipt(bundle / "receipt.json", receipt_bytes)
    export._write_receipt(bundle / "runtime-witness.json", encoded)
    return {**outputs, "receipt_path": str(bundle)}
