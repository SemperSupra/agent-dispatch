"""Offline stock T5 evidence and lifecycle integration tests, run from repo root."""
import hashlib
import zipfile
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml
from verify_run import HARNESS, REPO, verify

FLOW = ".github/workflows/truenas-stock-t5-governed.yml"
SOURCE = "a" * 40
TAG = "ad-rdte-stock-t5-v1.2.3"


class Qualification(unittest.TestCase):
    def check_archive_bindings(self, args, records):
        root = args[0]
        jobs = yaml.load(Path(FLOW).read_text(), Loader=yaml.BaseLoader)["jobs"]
        mutations = {}
        for stem, record in records.items():
            native = dict(record)
            if stem.endswith("-run"):
                native.update(workflow_id=451063111, repository=dict(full_name=REPO, id=1350205857),
                              head_repository=dict(id=1350205857), triggering_actor=dict(id=324390518))
                changes = [dict(workflow_id=1), dict(repository=dict(full_name=REPO, id=1)),
                           dict(head_repository=dict(id=1)), dict(triggering_actor=dict(id=1))]
            elif stem.endswith("-job"):
                steps = [dict(name=s["name"], status="completed", conclusion="success")
                         for s in jobs[record["name"]]["steps"] if "name" in s]
                native.update(head_branch=TAG, labels=["ubuntu-24.04"], runner_group_name="GitHub Actions",
                              steps=steps)
                changes = [dict(head_branch="other"), dict(labels=["self-hosted"]),
                           dict(runner_group_name="other"), dict(steps=[]),
                           dict(steps=steps[1:]), dict(steps=steps[::-1]), dict(steps=steps + steps[:1])]
                for change in (dict(conclusion="failure"), dict(conclusion="skipped"), dict(status="in_progress")):
                    changes.append(dict(steps=steps[:-1] + [{**steps[-1], **change}]))
            else:
                continue
            path = root / (stem + ".json")
            path.write_text(json.dumps(native))
            variants = [{**native, **change} for change in changes]
            if stem.endswith("-job"):
                variants.append({k: v for k, v in native.items() if k != "run_attempt"})
            mutations[path] = variants
        verify(*args, archives=True)
        for path, variants in mutations.items():
            original = path.read_text()
            for index, variant in enumerate(variants):
                with self.subTest(file=path.name, variant=index):
                    try:
                        path.write_text(json.dumps(variant))
                        with self.assertRaises((ValueError, KeyError)):
                            verify(*args, archives=True)
                    finally:
                        path.write_text(original)

    def test_receipts(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            records = {}
            for mode, num in (("canary", 99), ("guest", 100)):
                claim = f"refs/tags/ad-rdte-consumed/{SOURCE}-{mode}"
                records[mode + "-run"] = dict(
                    id=num, run_attempt=1, head_branch=TAG, head_sha=SOURCE,
                    event="workflow_dispatch", status="completed", conclusion="success",
                    path=FLOW, display_title=f"TrueNAS stock T5 {mode} {TAG}",
                    actor=dict(id=324390518), repository=dict(full_name=REPO))
                jobs = ("reserve",) if mode == "canary" else ("reserve", "guest")
                for i, job in enumerate(jobs):
                    records[f"{mode}-{job}-job"] = dict(
                        id=2*num+i, name=job, run_id=num, run_attempt=1, head_sha=SOURCE,
                        status="completed", conclusion="success")
                records[mode + "-ref"] = dict(ref=claim, object=dict(type="commit", sha=SOURCE))
                records[mode + "-reservation"] = dict(
                    schema="truenas-stock-t5-reservation/v1", mode=mode, run_id=num,
                    attempt=1, source_sha=SOURCE, tag=TAG, claim_ref=claim,
                    ruleset_id=29359575, guest_launched=False)
            records["stock-t5"] = dict(
                schema="stock-t5-guest/v1", version="25.10.7", source=SOURCE,
                harness=HARNESS, run="100", canary="99", lifecycle_verified=True,
                retirement_verified=True, product_accepted=False)
            for name, record in records.items():
                (root / (name + ".json")).write_text(json.dumps(record))
            args = root, SOURCE, TAG, 99, 100
            verify(*args)
            for index, stem in enumerate(("canary-reservation", "guest-reservation", "stock-t5")):
                report = stem == "stock-t5"
                path = root / (stem + ".zip")
                with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
                    z.writestr("stock-t5.json" if report else "t5-reservation.json",
                               json.dumps(records[stem]))
                data = path.read_bytes()
                meta = dict(id=index + 1, size_in_bytes=len(data),
                            digest="sha256:" + hashlib.sha256(data).hexdigest(),
                            name="truenas-stock-t5-" + ("guest" if report else "reservation"),
                            workflow_run=dict(id=100 if index else 99, head_sha=SOURCE,
                                              head_branch=TAG, repository_id=1350205857,
                                              head_repository_id=1350205857))
                (root / (stem + "-artifact.json")).write_text(json.dumps(meta))
            self.check_archive_bindings(args, records)
            sidecar = root / "stock-t5-artifact.json"
            for change in (dict(id=1), dict(digest="sha256:" + "0"*64), dict(size_in_bytes=0),
                           dict(name="wrong"), dict(workflow_run={**meta["workflow_run"], "id": 99})):
                sidecar.write_text(json.dumps({**meta, **change}))
                with self.assertRaises(ValueError):
                    verify(*args, archives=True)
            sidecar.write_text(json.dumps(meta))
            path.write_bytes(data + b"x")
            with self.assertRaises(ValueError):
                verify(*args, archives=True)
            with zipfile.ZipFile(path, "a") as z:
                z.writestr("extra.json", "{}")
            meta.update(size_in_bytes=path.stat().st_size,
                        digest="sha256:" + hashlib.sha256(path.read_bytes()).hexdigest())
            sidecar.write_text(json.dumps(meta))
            with self.assertRaises(ValueError):
                verify(*args, archives=True)
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                verify(*args, archives=True)
            for name, record in records.items():
                path = root / (name + ".json")
                path.write_text(json.dumps(record))
                original = path.read_text()
                for key in record:
                    with self.subTest(name=name, key=key):
                        path.write_text(json.dumps({**record, key: None}))
                        with self.assertRaises((ValueError, KeyError, TypeError)):
                            verify(*args)
                path.write_text('{"x":0,"x":1}')
                with self.assertRaisesRegex(ValueError, "duplicate"):
                    verify(*args)
                path.unlink()
                with self.assertRaises(FileNotFoundError):
                    verify(*args)
                path.write_text(original)
            guest_job = root / "guest-guest-job.json"
            original = guest_job.read_text()
            for change in (dict(conclusion="skipped"), dict(id=198), dict(run_id=99),
                           dict(head_sha="b"*40), dict(run_attempt=2), dict(name="reserve")):
                guest_job.write_text(json.dumps({**records["guest-guest-job"], **change}))
                with self.assertRaises(ValueError):
                    verify(*args)
            guest_job.write_text(original)
            for change in (dict(retirement_verified=1), dict(product_accepted=True),
                           dict(canary="100"), dict(version="25.04.2.6")):
                path.write_text(json.dumps({**records["stock-t5"], **change}))
                with self.assertRaises(ValueError):
                    verify(*args)

    def test_lifecycle(self):
        workflow = yaml.load(Path(FLOW).read_text(), Loader=yaml.BaseLoader)
        job = workflow["jobs"]["guest"]
        self.assertEqual(job["env"]["HARNESS_SHA"], HARNESS)
        script = job["steps"][-3]["run"]
        for interval, status, events in [
            ("10", 0, ["started", "heartbeat", "exited"]),
            ("60", 1, ["started", "failed"]),
            ("0", 1, []),
        ]:
            with self.subTest(interval=interval), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                (root / "scripts").mkdir()
                fake = root / "scripts/gha_kvm_truenas_rdte.sh"
                fake.write_text("""echo PRIVATE_SENTINEL >&2
mkdir t5/vm
echo '{"oracleSatisfied":true,"private":"PRIVATE_SENTINEL"}' >t5/vm/install-result.json
echo '{"oracleSatisfied":true}' >t5/vm/middleware-health.json
echo '{"oracleSatisfied":false}' >t5/vm/data-pool.json
echo '{"oracleSatisfied":true}' >t5/vm/apps-runtime.json
""" +
                                ("sleep 11\nrm -r t5/vm\n" if not status else "") + f"exit {status}\n")
                result = subprocess.run(
                    ["bash", "-c", script], cwd=d, capture_output=True, text=True,
                    timeout=30, env=dict(PATH=os.environ["PATH"], HEARTBEAT_SECONDS=interval,
                                         GITHUB_RUN_ID="100", RUNNER_TEMP=d))
                self.assertEqual(result.returncode, status)
                self.assertEqual((root / "t5/completed").exists(), status == 0)
                self.assertNotIn("PRIVATE_SENTINEL", result.stdout + result.stderr)
                messages = [json.loads(line) for line in result.stdout.splitlines()]
                self.assertEqual([msg["event"] for msg in messages], events)
                if messages:
                    self.assertIsNone(messages[0]["last_observed"])
                    self.assertEqual(messages[-1]["last_observed"], "middleware-health")
                    self.assertTrue(all(msg["seconds_since_advance"] >= 0 for msg in messages))
                self.assertTrue(all(msg["run"] == "100" for msg in messages))


if __name__ == "__main__":
    unittest.main()
