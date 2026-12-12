#!/usr/bin/env python3
import json
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import truenas_session_manifest as manifest_mod
import truenas_session_runner as runner
from truenas_session_manifest import SessionError

TARGETS = ROOT / "config" / "truenas-rdte-targets.json"
PROVIDERS = ROOT / "config" / "truenas-capsule-providers.json"


def capsule(cid, provider, port, dependencies=None):
    return {
        "schema": "truenas-capsule/v1",
        "id": cid,
        "kind": "official-catalog-control" if provider == "official-catalog-t6" else "foundry-product",
        "provider": provider,
        "authority": {"repository": "SemperSupra/truenas-app-foundry-private", "issue": 282},
        "exact": {"source_ref": "0123456789012345678901234567890123456789", "artifact": "fixture"},
        "namespace": f"rdte-{cid}",
        "ports": [port],
        "requirements": ["apps", "zfs-pool"],
        "resources": {"memory_mib": 1024, "download_mib": 128, "estimated_minutes": 5},
        "phases": {"setup": True, "apply": True, "verify": True, "cleanup": True},
        "oracle": "existing provider oracle",
        "receipt_contract": "truenas-capsule-execution/v1",
        "retry_policy": "read-only-reconcile",
        "mutating": True,
        "cleanup_required": True,
        "dependencies": dependencies or [],
    }


def manifest(capsules):
    doc = {
        "schema": "truenas-session/v1",
        "session_id": "tn-26-beta3-runner-static-001",
        "version": "26.0.0-BETA.3",
        "authority": {"repository": "SemperSupra/agent-dispatch-private", "issue": 480},
        "budget": {"guest_memory_mib": 8192, "download_mib": 1024, "timeout_minutes": 45},
        "pool": {"name": "rdtepool", "data_disks": 2},
        "capsules": capsules,
    }
    doc["manifest_sha256"] = manifest_mod.manifest_digest(doc)
    return doc


FAKE_EXECUTOR = r"""#!/usr/bin/env python3
import argparse, json, pathlib, sys
p=argparse.ArgumentParser()
p.add_argument("--capsule", required=True)
p.add_argument("--context", required=True)
p.add_argument("--out", required=True)
a=p.parse_args()
desc=json.loads(pathlib.Path(a.capsule).read_text())
ctx=json.loads(pathlib.Path(a.context).read_text())
cap=desc["capsule"]; provider=desc["provider"]
cfg=ctx[cap["id"]]
if cfg.get("emit") is False:
    raise SystemExit(cfg.get("returncode", 3))
receipt={
  "schema":"truenas-capsule-execution/v1",
  "capsule_id":cap["id"],
  "provider":cap["provider"],
  "provider_probe":provider["probe"],
  "manifest_sha256":desc["manifest_sha256"],
  "verdict":cfg.get("verdict","SUPPORTED"),
  "mutating":cap["mutating"],
  "cleanup_required":cap["cleanup_required"],
  "cleanup_satisfied":cfg.get("cleanup_satisfied",True),
  "platform_healthy":cfg.get("platform_healthy",True),
  "authority_satisfied":cfg.get("authority_satisfied",True),
  "resource_guardrail_satisfied":cfg.get("resource_guardrail_satisfied",True)
}
if "manifest_sha256" in cfg:
    receipt["manifest_sha256"]=cfg["manifest_sha256"]
pathlib.Path(a.out).write_text(json.dumps(receipt))
raise SystemExit(cfg.get("returncode",0))
"""


class SessionRunnerTests(unittest.TestCase):
    def temp_json(self, value):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        with f:
            json.dump(value, f, indent=2, sort_keys=True)
            f.write("\n")
        path = pathlib.Path(f.name)
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        return path

    def executor(self):
        f = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False)
        with f:
            f.write(FAKE_EXECUTOR)
        path = pathlib.Path(f.name)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        return path

    def execute_session(self, doc, context):
        root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, ignore_errors=True))
        return runner.run_session(
            self.temp_json(doc),
            TARGETS,
            PROVIDERS,
            self.executor(),
            self.temp_json(context),
            root / "receipts",
        )

    def test_clean_session_preserves_independent_product_failure(self):
        doc = manifest([
            capsule("catalog-control", "official-catalog-t6", 18080),
            capsule("foliorelay", "foliorelay-t6", 18081),
        ])
        result = self.execute_session(doc, {
            "catalog-control": {"verdict": "SUPPORTED"},
            "foliorelay": {"verdict": "ORACLE_FAILURE"},
        })
        self.assertEqual(result["classification"], "SESSION_CLEAN")
        self.assertTrue(result["session_clean"])
        self.assertFalse(result["product_acceptance_inferred"])
        self.assertEqual([x["verdict"] for x in result["capsules"]], ["SUPPORTED", "ORACLE_FAILURE"])

    def test_cleanup_failure_stops_later_mutation(self):
        doc = manifest([
            capsule("first", "official-catalog-t6", 18080),
            capsule("second", "foliorelay-t6", 18081),
        ])
        result = self.execute_session(doc, {
            "first": {"verdict": "ORACLE_FAILURE", "cleanup_satisfied": False},
            "second": {"verdict": "SUPPORTED"},
        })
        self.assertEqual(result["classification"], "SESSION_CONTAMINATED")
        self.assertEqual(result["capsules"][1]["verdict"], "NOT_EXECUTED")
        self.assertIn("SESSION_CONTAMINATED", result["capsules"][1]["reason"])

    def test_failed_dependency_skips_only_dependent_capsule(self):
        doc = manifest([
            capsule("first", "official-catalog-t6", 18080),
            capsule("dependent", "foliorelay-t6", 18081, ["first"]),
            capsule("independent", "garm-t6", 18082),
        ])
        result = self.execute_session(doc, {
            "first": {"verdict": "ORACLE_FAILURE"},
            "dependent": {"verdict": "SUPPORTED"},
            "independent": {"verdict": "SUPPORTED"},
        })
        verdicts = {x["capsule_id"]: x["verdict"] for x in result["capsules"]}
        self.assertEqual(verdicts["first"], "ORACLE_FAILURE")
        self.assertEqual(verdicts["dependent"], "NOT_EXECUTED")
        self.assertEqual(verdicts["independent"], "SUPPORTED")
        self.assertEqual(result["classification"], "SESSION_CLEAN")

    def test_nonexecutable_python_adapter_uses_interpreter(self):
        doc = manifest([capsule("first", "official-catalog-t6", 18080)])
        root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, ignore_errors=True))
        executable = self.executor()
        executable.chmod(0o644)
        self.assertFalse(executable.stat().st_mode & stat.S_IXUSR)
        result = runner.run_session(
            self.temp_json(doc), TARGETS, PROVIDERS, executable,
            self.temp_json({"first": {"verdict": "SUPPORTED"}}), root / "receipts"
        )
        self.assertEqual(result["capsules"][0]["verdict"], "SUPPORTED")

    def test_executor_without_receipt_fails_closed(self):
        doc = manifest([
            capsule("first", "official-catalog-t6", 18080),
            capsule("second", "foliorelay-t6", 18081),
        ])
        result = self.execute_session(doc, {
            "first": {"emit": False, "returncode": 7},
            "second": {"verdict": "SUPPORTED"},
        })
        self.assertEqual(result["classification"], "SESSION_CONTAMINATED")
        self.assertEqual(result["capsules"][0]["verdict"], "HARNESS_FAILURE")
        self.assertFalse(result["capsules"][0]["platform_healthy"])
        self.assertEqual(result["capsules"][1]["verdict"], "NOT_EXECUTED")

    def test_existing_receipt_directory_refused_before_execution(self):
        doc = manifest([capsule("first", "official-catalog-t6", 18080)])
        with tempfile.TemporaryDirectory() as root:
            out = pathlib.Path(root) / "receipts"
            out.mkdir()
            stale = out / "first.json"
            stale.write_text('{"verdict":"SUPPORTED"}', encoding="utf-8")
            with mock.patch.object(runner, "execute_capsule") as execute:
                with self.assertRaisesRegex(SessionError, "receipt directory already exists"):
                    runner.run_session(self.temp_json(doc), TARGETS, PROVIDERS,
                                       self.executor(), self.temp_json({}), out)
                execute.assert_not_called()
            self.assertEqual(stale.read_text(), '{"verdict":"SUPPORTED"}')

    def test_manifest_change_between_validation_and_load_refused(self):
        doc = manifest([capsule("first", "official-catalog-t6", 18080)])
        path = self.temp_json(doc)
        changed = json.loads(json.dumps(doc))
        changed["capsules"][0]["namespace"] = "rdte-changed"
        with tempfile.TemporaryDirectory() as root:
            out = pathlib.Path(root) / "receipts"
            with mock.patch.object(runner, "load_json", return_value=changed), \
                    mock.patch.object(runner, "execute_capsule") as execute:
                with self.assertRaisesRegex(SessionError, "manifest changed after validation"):
                    runner.run_session(path, TARGETS, PROVIDERS,
                                       self.executor(), self.temp_json({}), out)
                execute.assert_not_called()
            self.assertFalse(out.exists())

    def test_receipt_manifest_drift_fails_closed(self):
        doc = manifest([capsule("first", "official-catalog-t6", 18080)])
        with self.assertRaisesRegex(SessionError, "receipt manifest identity mismatch"):
            self.execute_session(doc, {
                "first": {
                    "verdict": "SUPPORTED",
                    "manifest_sha256": "0" * 64,
                }
            })


    def test_session_events_are_correlated_and_secret_free(self):
        doc = manifest([capsule("first", "official-catalog-t6", 18080)])
        root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, ignore_errors=True))
        result = runner.run_session(
            self.temp_json(doc), TARGETS, PROVIDERS, self.executor(),
            self.temp_json({"first": {"verdict": "SUPPORTED",
                                      "secret_value": "synthetic-should-never-log"}}),
            root / "receipts",
            event_policy=runner.EventPolicy(event_verbosity="minimal", log_level="quiet",
                                            heartbeat_verbosity="minimal", heartbeat_seconds=1),
            correlation=runner.Correlation(trace_id="r112-trace", work_id="hlib.3",
                                            delegation_id="d.1", assignment_id="a.1",
                                            attempt_id="t.1"),
        )
        self.assertEqual(result["classification"], "SESSION_CLEAN")
        events_file = root / "receipts" / "events.ndjson"
        rows = [json.loads(v) for v in events_file.read_text().splitlines()]
        self.assertEqual([x["event_code"] for x in rows], [
            "telemetry.policy_effective", "execution.session_started",
            "dispatch.capsule_selected", "execution.capsule_started",
            "observation.receipt_recorded", "reconciliation.capsule_classified",
            "retirement.cleanup_report_observed", "reconciliation.session_classified"])
        self.assertEqual([x["sequence"] for x in rows], list(range(1,9)))
        self.assertEqual(rows[-1]["status"], "SESSION_CLEAN")
        self.assertTrue(all(x["correlation"]["trace_id"] == "r112-trace" for x in rows))
        self.assertTrue(all(x["correlation"]["assignment_id"] == "a.1" for x in rows))
        self.assertTrue(all(x["admission_proven"] is False and x["effect_proven"] is False for x in rows))
        self.assertNotIn("synthetic-should-never-log", events_file.read_text())
        self.assertEqual(stat.S_IMODE(events_file.stat().st_mode), 0o600)

    def test_invalid_provider_receipt_preserves_uncertain_event(self):
        doc = manifest([capsule("first", "official-catalog-t6", 18080)])
        root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, ignore_errors=True))
        with self.assertRaisesRegex(SessionError, "receipt manifest identity mismatch"):
            runner.run_session(
                self.temp_json(doc), TARGETS, PROVIDERS, self.executor(),
                self.temp_json({"first": {"verdict": "SUPPORTED",
                                          "manifest_sha256": "0"*64}}),
                root / "receipts",
            )
        rows = [json.loads(v) for v in (root / "receipts" / "events.ndjson").read_text().splitlines()]
        self.assertEqual(rows[-1]["event_code"], "reconciliation.session_interrupted")
        self.assertEqual(rows[-1]["status"], "UNCERTAIN")
        self.assertFalse(rows[-1]["effect_proven"])


    def test_final_receipt_commit_is_distinct_from_in_memory_classification(self):
        doc = manifest([capsule("first", "official-catalog-t6", 18080)])
        root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, ignore_errors=True))
        final = root / "final.json"
        value = runner.run_session(
            self.temp_json(doc), TARGETS, PROVIDERS, self.executor(),
            self.temp_json({"first": {"verdict": "SUPPORTED"}}), root / "receipts",
            final_receipt_path=final,
        )
        self.assertEqual(json.loads(final.read_text()), value)
        rows = [json.loads(v) for v in (root / "receipts" / "events.ndjson").read_text().splitlines()]
        self.assertEqual(rows[-2]["event_code"], "reconciliation.session_classified")
        self.assertEqual(rows[-1]["event_code"], "reconciliation.session_receipt_committed")
        self.assertFalse(rows[-1]["effect_proven"])
        self.assertFalse(rows[-1]["admission_proven"])


if __name__ == "__main__":
    unittest.main()
