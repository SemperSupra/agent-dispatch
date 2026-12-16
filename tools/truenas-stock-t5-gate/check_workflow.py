"""Run from the repository root with PyYAML. No VM or provider access required."""

import json
import os
import pathlib
import subprocess
import sys
import tempfile

import yaml

if not __debug__:
    raise RuntimeError("Run without -O so contract assertions are enabled")
w = yaml.load(
    open(".github/workflows/truenas-stock-t5-governed.yml"), Loader=yaml.BaseLoader
)
j = w["jobs"]["guest"]
assert (
    j["needs"] == "reserve"
    and "github.run_attempt == 1" in j["if"]
    and "needs.reserve.result == 'success'" in j["if"]
)
assert (
    j["permissions"] == {"contents": "read"}
    and j["concurrency"]["group"] == "agent-dispatch-heavyweight-rdte"
)
assert "pull_request" not in w["on"] and list(w["on"]) == ["workflow_dispatch"]
for job in w["jobs"].values():
    for step in job["steps"]:
        if "run" in step:
            subprocess.run(["bash", "-n"], input=step["run"], text=True, check=True)
code = j["steps"][-2]["run"].split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
keys = "vendor_iso_digest installer_install_completed installed_middleware_authenticated data_pool_created apps_runtime_exercised app_lifecycle_exercised".split()
stages = ["install_result", "installed_middleware", "data_pool", "apps_runtime", "app_lifecycle"]
cases = [
    "ok",
    "leftover",
    "no_receipt",
    "incomplete",
    "wrong_version",
    "bad_phase",
    "wrong_runtime",
    "running",
    "invalid",
    "digest_mismatch",
    "invalid_digest",
    "missing_stage",
    "non_boolean_stage",
] + keys + stages
for case in cases:
    with tempfile.TemporaryDirectory() as d:
        root = pathlib.Path(d) / "t5"
        root.mkdir()
        if case != "incomplete":
            (root / "completed").touch()
        if case == "leftover":
            (root / "vm").mkdir()
        raw = dict(
            target=dict(
                product="truenas",
                version="wrong" if case == "wrong_version" else "25.10.7",
                rung="T5",
                compute_fixture=None,
            ),
            phase="x" if case == "bad_phase" else "app-lifecycle",
            classification="SUPPORTED",
            oracleSatisfied=True,
            outer_runtime_requested="cre" if case == "wrong_runtime" else "stock",
            oracles={k: k != case for k in keys},
            extra="MUST_NOT_APPEAR",
        )
        digest = "invalid" if case == "invalid_digest" else "a" * 64
        raw["source"] = {
            "expected_sha256": digest,
            "observed_sha256": "b" * 64 if case == "digest_mismatch" else digest,
        }
        for stage in stages:
            raw[stage] = {"oracleSatisfied": stage != case}
        if case == "missing_stage":
            del raw["install_result"]
        if case == "non_boolean_stage":
            raw["apps_runtime"]["oracleSatisfied"] = 1
        if case != "no_receipt":
            (root / "raw.json").write_text(
                "{" if case == "invalid" else json.dumps(raw)
            )
        stub = root / "pgrep"
        stub.write_text("#!/bin/sh\nexit " + ("0" if case == "running" else "1") + "\n")
        stub.chmod(0o700)
        r = subprocess.run(
            [sys.executable, "-I", "-c", code],
            cwd=d,
            env=dict(
                PATH=str(root) + ":" + os.environ["PATH"],
                RUNNER_TEMP=d,
                GITHUB_SHA="a" * 40,
                HARNESS_SHA="b" * 40,
                GITHUB_RUN_ID="100",
                CANARY_RUN_ID="99",
            ),
            capture_output=True,
        )
        result = (root.parent / "stock-t5.json").read_text()
        assert (
            (r.returncode == 0) == (case == "ok")
            and "MUST_NOT_APPEAR" not in result
            and json.loads(result)["product_accepted"] is False
        ), case
print(f"{len(cases)} report cases passed")
