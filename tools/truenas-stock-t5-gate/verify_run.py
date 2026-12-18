"""Cross-check saved public Actions metadata and minimized stock T5 receipts."""

import argparse
import hashlib
import io
import zipfile
import zlib
import json
import pathlib
import re
import sys

HARNESS = "0201c178cb34d6ea8902bbac548dc95d3919b648"
REPO = "SemperSupra/agent-dispatch"
REPO_ID = 1350205857
REQUIRED_STEPS = {
    "reserve": [
        "Build the stock T5 reservation gate",
        "Verify the exact protected source and consume the one-use reservation",
        "Retain the native reservation receipt",
    ],
    "guest": [
        "Check stock KVM prerequisites",
        "Exercise one synthetic stock T5 lifecycle",
        "Independently check retirement and minimize evidence",
        "Retain only the fixed public report",
    ],
}


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def read(path):
    with path.open("rb") as stream:
        data = stream.read(1048577)
    if len(data) > 1048576:
        raise ValueError("oversized input")
    return json.loads(data, object_pairs_hook=unique)


def require(actual, expected):
    if type(actual) is not type(expected) or actual != expected:
        raise ValueError("mismatch")


def exact(record, fields):
    require(set(record), set(fields))
    for key, value in fields.items():
        require(record[key], value)


def archived(root, stem, source, tag, run_id, seen):
    """Check original bytes before reading the one expected JSON member in memory."""
    meta = read(root / (stem + "-artifact.json"))
    report = stem == "stock-t5"
    member = "stock-t5.json" if report else "t5-reservation.json"
    require(meta["name"], "truenas-stock-t5-" + ("guest" if report else "reservation"))
    identity = meta["id"]
    if type(identity) is not int or identity <= 0 or identity in seen:
        raise ValueError("invalid or reused artifact ID")
    seen.add(identity)
    binding = meta["workflow_run"]
    for key, expected in dict(id=run_id, head_sha=source, head_branch=tag,
                              repository_id=REPO_ID, head_repository_id=REPO_ID).items():
        require(binding[key], expected)
    with (root / (stem + ".zip")).open("rb") as stream:
        data = stream.read(1048577)
    if len(data) > 1048576:
        raise ValueError("oversized archive")
    require(meta["size_in_bytes"], len(data))
    require(meta["digest"], "sha256:" + hashlib.sha256(data).hexdigest())
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        require(archive.namelist(), [member])
        info = archive.getinfo(member)
        if info.file_size > 65536 or info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise ValueError("unexpected member")
        return json.loads(archive.read(info), object_pairs_hook=unique)


def check_native_job(job, name, tag):
    """Cross-check the required steps in the original job response."""
    require(job["run_attempt"], 1)
    require(job["head_branch"], tag)
    require(job["labels"], ["ubuntu-24.04"])
    require(job["runner_group_name"], "GitHub Actions")
    if not isinstance(job["steps"], list):
        raise ValueError("invalid steps")
    required = REQUIRED_STEPS[name]
    observed = []
    for step in job["steps"]:
        # GitHub also supplies setup, checkout and finalization steps.
        if step["name"] in required:
            require(step["status"], "completed")
            require(step["conclusion"], "success")
            observed.append(step["name"])
    require(observed, required)


def verify(root, source, tag, canary, guest, archives=False):
    seen = set()

    def receipt(stem, run_id):
        if archives:
            return archived(root, stem, source, tag, run_id, seen)
        return read(root / (stem + ".json"))

    if not (re.fullmatch("[0-9a-f]{40}", source)
            and re.fullmatch(r"ad-rdte-stock-t5-v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}", tag)
            and 0 < canary != guest > 0):
        raise ValueError("invalid binding")
    job_ids = set()
    for mode, run_id in (("canary", canary), ("guest", guest)):
        run = read(root / (mode + "-run.json"))
        for key, value in dict(
            id=run_id, run_attempt=1, head_branch=tag, head_sha=source,
            event="workflow_dispatch", status="completed", conclusion="success",
            path=".github/workflows/truenas-stock-t5-governed.yml",
            display_title=f"TrueNAS stock T5 {mode} {tag}",
        ).items():
            require(run[key], value)
        require(run["actor"]["id"], 324390518)
        require(run["repository"]["full_name"], REPO)
        if archives:
            require(run["workflow_id"], 451063111)
            require(run["repository"]["id"], REPO_ID)
            require(run["head_repository"]["id"], REPO_ID)
            require(run["triggering_actor"]["id"], 324390518)
        jobs = ("reserve",) if mode == "canary" else ("reserve", "guest")
        for name in jobs:
            job = read(root / f"{mode}-{name}-job.json")
            for key, value in dict(name=name, run_id=run_id, head_sha=source,
                                   status="completed", conclusion="success").items():
                require(job[key], value)
            if archives:
                check_native_job(job, name, tag)
            elif "run_attempt" in job:
                require(job["run_attempt"], 1)
            identity = job["id"]
            if type(identity) is not int or identity <= 0 or identity in job_ids:
                raise ValueError("invalid or reused job")
            job_ids.add(identity)
        claim = f"refs/tags/ad-rdte-consumed/{source}-{mode}"
        ref = read(root / (mode + "-ref.json"))
        require(ref["ref"], claim)
        require(ref["object"]["type"], "commit")
        require(ref["object"]["sha"], source)
        exact(receipt(mode + "-reservation", run_id), dict(
            schema="truenas-stock-t5-reservation/v1", mode=mode, run_id=run_id,
            attempt=1, source_sha=source, tag=tag, claim_ref=claim,
            ruleset_id=29359575, guest_launched=False,
        ))
    exact(receipt("stock-t5", guest), dict(
        schema="stock-t5-guest/v1", version="25.10.7", source=source,
        harness=HARNESS, run=str(guest), canary=str(canary), lifecycle_verified=True,
        retirement_verified=True, product_accepted=False,
    ))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=pathlib.Path)
    parser.add_argument("source")
    parser.add_argument("tag")
    parser.add_argument("canary", type=int)
    parser.add_argument("guest", type=int)
    parser.add_argument("--archives", action="store_true",
                        help="Require original ZIPs and artifact metadata for all three receipts")
    args = parser.parse_args()
    try:
        verify(**vars(args))
    except (ValueError, KeyError, TypeError, OSError, RecursionError, RuntimeError, zipfile.BadZipFile, zlib.error, EOFError):
        sys.exit("HOLD: incomplete or inconsistent evidence. Reconcile without retry.")
    print("Archive digests and records consistent." if args.archives else
          "Extracted records consistent. Archive digests unchecked.")
    print("Independently verify provider origin before acceptance.")
