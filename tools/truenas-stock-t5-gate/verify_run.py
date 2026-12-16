"""Cross-check saved public Actions metadata and minimized stock T5 receipts."""

import argparse
import json
import pathlib
import re
import sys

HARNESS = "0201c178cb34d6ea8902bbac548dc95d3919b648"
REPO = "SemperSupra/agent-dispatch"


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


def verify(root, source, tag, canary, guest):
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
        jobs = ("reserve",) if mode == "canary" else ("reserve", "guest")
        for name in jobs:
            job = read(root / f"{mode}-{name}-job.json")
            for key, value in dict(name=name, run_id=run_id, head_sha=source,
                                   status="completed", conclusion="success").items():
                require(job[key], value)
            if "run_attempt" in job:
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
        exact(read(root / (mode + "-reservation.json")), dict(
            schema="truenas-stock-t5-reservation/v1", mode=mode, run_id=run_id,
            attempt=1, source_sha=source, tag=tag, claim_ref=claim,
            ruleset_id=29359575, guest_launched=False,
        ))
    exact(read(root / "stock-t5.json"), dict(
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
    args = parser.parse_args()
    try:
        verify(**vars(args))
    except (ValueError, KeyError, TypeError, OSError, RecursionError):
        sys.exit("HOLD: incomplete or inconsistent evidence. Reconcile without retry.")
    print("Consistent stock T5 records. Origin and artifact custody require independent verification.")
