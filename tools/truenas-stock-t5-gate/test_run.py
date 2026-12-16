"""Offline stock T5 evidence and lifecycle integration tests, run from repo root."""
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
            for name, record in records.items():
                path = root / (name + ".json")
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
                fake.write_text("echo PRIVATE_SENTINEL >&2\n" +
                                ("sleep 11\n" if not status else "") + f"exit {status}\n")
                result = subprocess.run(
                    ["bash", "-c", script], cwd=d, capture_output=True, text=True,
                    timeout=30, env=dict(PATH=os.environ["PATH"], HEARTBEAT_SECONDS=interval,
                                         GITHUB_RUN_ID="100", RUNNER_TEMP=d))
                self.assertEqual(result.returncode, status)
                self.assertEqual((root / "t5/completed").exists(), status == 0)
                self.assertNotIn("PRIVATE_SENTINEL", result.stdout + result.stderr)
                messages = [json.loads(line) for line in result.stdout.splitlines()]
                self.assertEqual([msg["event"] for msg in messages], events)
                self.assertTrue(all(msg["run"] == "100" for msg in messages))


if __name__ == "__main__":
    unittest.main()
