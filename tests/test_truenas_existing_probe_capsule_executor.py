#!/usr/bin/env python3
import json
import os
import subprocess
import pathlib
import sys
import stat
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import truenas_existing_probe_capsule_executor as exe
import truenas_session_manifest as manifest_mod
import truenas_session_runner as session_runner
from truenas_session_manifest import SessionError


class ExistingProbeExecutorTests(unittest.TestCase):
    def temp_root(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        return pathlib.Path(td.name)

    def fixture(self, provider_id):
        root = self.temp_root()
        probe = root / "probe.py"
        probe.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        password = root / "password"
        password.write_text("test\n", encoding="utf-8")
        control = root / "control"
        control.mkdir()
        oracle = root / "minecraft_java_status_oracle.py"
        oracle.write_text("# pinned synthetic oracle\n", encoding="utf-8")
        observer = root / "observer"
        observer.write_bytes(b"synthetic observer fixture")
        ports = {
            "litellm-t6": {"service": 18100},
            "wow-sidecar-t6": {},
            "garm-t6": {"service": 18101},
            "official-catalog-t6": {},
            "minecraft-paper-t6": {"status": 18105},
            "foliorelay-t6": {"control": 18102, "ipp": 18103, "observer": 18104},
        }[provider_id]
        descriptor = {
            "schema": "truenas-capsule-dispatch/v1",
            "manifest_sha256": "a" * 64,
            "capsule": {
                "id": "capsule-one",
                "provider": provider_id,
                "mutating": True,
                "cleanup_required": True,
            },
            "provider": {
                "id": provider_id,
                "probe": str(probe),
            },
        }
        context = {
            "schema": "truenas-capsule-context/v1",
            "manifest_sha256": descriptor["manifest_sha256"],
            "host": "127.0.0.1",
            "middleware_port": 18000,
            "password_file": str(password),
            "tls": True,
            "providers": {
                provider_id: {
                    "control_dir": str(control),
                    "foundry_commit": "1" * 40,
                    "ports": ports,
                    **({"status_oracle": str(oracle),
                        "expected_system_version": "TrueNAS-25.04.1"} if provider_id == "minecraft-paper-t6" else {}),
                    **({"observer_binary": str(observer), "target_version": "26.0.0-BETA.3",
                        "expected_system_version": "TrueNAS-26.0.0-BETA.3"} if provider_id == "foliorelay-t6" else {}),
                }
            },
        }
        return root, descriptor, context

    def test_existing_provider_commands_preserve_current_probe_arguments(self):
        expected = {
            "litellm-t6": ["--service-port", "18100", "--state-timeout", "240"],
            "wow-sidecar-t6": ["--state-timeout", "240"],
            "garm-t6": ["--service-port", "18101", "--state-timeout", "240"],
            "official-catalog-t6": ["--state-timeout", "240"],
            "minecraft-paper-t6": [
                "--status-port", "18105", "--status-oracle",
                "--expected-system-version", "TrueNAS-25.04.1",
                "--job-timeout", "600", "--state-timeout", "480"
            ],
            "foliorelay-t6": [
                "--control-port", "18102",
                "--ipp-port", "18103",
                "--observer-port", "18104",
                "--state-timeout", "300", "--observer-binary", "--target-version",
                "26.0.0-BETA.3", "--expected-system-version", "TrueNAS-26.0.0-BETA.3",
            ],
        }
        for provider_id, required in expected.items():
            with self.subTest(provider=provider_id):
                root, descriptor, context = self.fixture(provider_id)
                command = exe.build_probe_command(
                    descriptor, context, root / "provider-receipt.json"
                )
                self.assertEqual(command[0], sys.executable)
                self.assertIn("--host", command)
                self.assertIn("127.0.0.1", command)
                self.assertIn("--port", command)
                self.assertIn("18000", command)
                self.assertIn("--tls", command)
                self.assertIn("--password-file", command)
                self.assertIn("--control-dir", command)
                self.assertIn("--foundry-commit", command)
                for token in required:
                    self.assertIn(token, command)

    def test_supported_provider_receipt_maps_to_clean_supported_capsule(self):
        _, descriptor, _ = self.fixture("foliorelay-t6")
        receipt = exe.wrap_receipt(
            descriptor,
            {
                "classification": "SUPPORTED",
                "oracleSatisfied": True,
                "detail": "passed",
            },
            0,
            "",
        )
        self.assertEqual(receipt["verdict"], "SUPPORTED")
        self.assertTrue(receipt["cleanup_satisfied"])
        self.assertTrue(receipt["platform_healthy"])
        self.assertTrue(receipt["authority_satisfied"])
        self.assertTrue(receipt["resource_guardrail_satisfied"])

    def test_failed_provider_receipt_stops_fail_closed_until_membrane_exists(self):
        _, descriptor, _ = self.fixture("foliorelay-t6")
        receipt = exe.wrap_receipt(
            descriptor,
            {
                "classification": "ORACLE_FAILURE",
                "oracleSatisfied": False,
                "detail": "product oracle failed",
            },
            0,
            "",
        )
        self.assertEqual(receipt["verdict"], "ORACLE_FAILURE")
        self.assertFalse(receipt["cleanup_satisfied"])
        self.assertFalse(receipt["platform_healthy"])

    def test_minecraft_oracle_failure_with_verified_cleanup_is_not_contamination(self):
        _, descriptor, _ = self.fixture("minecraft-paper-t6")
        receipt = exe.wrap_receipt(descriptor, {
            "classification": "ORACLE_FAILURE",
            "oracleSatisfied": False,
            "detail": "app.create job failed",
            "post_failure_platform_healthy": True,
            "cleanup": {"attempted": True, "zero_residue": True,
                        "app_absent": True, "owned_world_dataset_absent": True}
        }, 2, "")
        self.assertEqual(receipt["verdict"], "ORACLE_FAILURE")
        self.assertTrue(receipt["cleanup_satisfied"])
        self.assertTrue(receipt["platform_healthy"])

    def test_minecraft_partial_cleanup_still_stops_mutation(self):
        _, descriptor, _ = self.fixture("minecraft-paper-t6")
        receipt = exe.wrap_receipt(descriptor, {
            "classification": "ORACLE_FAILURE", "oracleSatisfied": False,
            "post_failure_platform_healthy": True,
            "cleanup": {"attempted": True, "zero_residue": False,
                        "app_absent": True, "owned_world_dataset_absent": False}
        }, 2, "")
        self.assertFalse(receipt["cleanup_satisfied"])
        self.assertFalse(receipt["platform_healthy"])

    def test_missing_provider_receipt_is_harness_failure(self):
        _, descriptor, _ = self.fixture("official-catalog-t6")
        receipt = exe.wrap_receipt(descriptor, None, 7, "crashed")
        self.assertEqual(receipt["verdict"], "HARNESS_FAILURE")
        self.assertFalse(receipt["cleanup_satisfied"])
        self.assertFalse(receipt["platform_healthy"])
        self.assertIn("crashed", receipt["reason"])

    def test_session_runner_executes_one_existing_probe_capsule_end_to_end(self):
        root = self.temp_root()
        probe = root / "fake_probe.py"
        probe.write_text(
            """#!/usr/bin/env python3
import argparse, json, pathlib
p=argparse.ArgumentParser()
p.add_argument("--out", required=True)
p.add_argument("--host"); p.add_argument("--port"); p.add_argument("--password-file")
p.add_argument("--control-dir"); p.add_argument("--foundry-commit")
p.add_argument("--control-port"); p.add_argument("--ipp-port"); p.add_argument("--observer-port")
p.add_argument("--observer-binary", required=True); p.add_argument("--target-version", required=True)
p.add_argument("--expected-system-version", required=True)
p.add_argument("--timeout"); p.add_argument("--job-timeout"); p.add_argument("--state-timeout")
p.add_argument("--tls", action="store_true")
a=p.parse_args()
pathlib.Path(a.out).write_text(json.dumps({
  "classification":"SUPPORTED",
  "oracleSatisfied":True,
  "detail":"synthetic accepted existing-probe receipt"
})+"\\n")
""",
            encoding="utf-8",
        )
        password = root / "password"
        password.write_text("test\n", encoding="utf-8")
        control = root / "control"
        control.mkdir()

        observer = root / "observer"
        observer.write_bytes(b"synthetic observer fixture")

        targets = root / "targets.json"
        targets.write_text(json.dumps({
            "schema":"gha-kvm-truenas-targets/v1",
            "targets":[{"version":"26.0.0-BETA.3"}],
        })+"\n", encoding="utf-8")

        providers = root / "providers.json"
        providers.write_text(json.dumps({
            "schema":"truenas-capsule-providers/v1",
            "providers":[{
                "id":"foliorelay-t6",
                "kind":"foundry-product",
                "product":"foliorelay",
                "probe":str(probe),
                "control_artifact":"foliorelay-t6-beta3-control",
                "existing_selector":"foliorelay",
            }],
        })+"\n", encoding="utf-8")

        capsule = {
            "schema":"truenas-capsule/v1",
            "id":"foliorelay-one",
            "kind":"foundry-product",
            "provider":"foliorelay-t6",
            "authority":{"repository":"SemperSupra/folio-relay","issue":29},
            "exact":{"source_ref":"1"*40},
            "namespace":"rdte-foliorelay-one",
            "ports":[18102,18103,18104],
            "requirements":["apps","zfs-pool"],
            "resources":{"memory_mib":1024,"download_mib":64,"estimated_minutes":2},
            "phases":{"setup":True,"apply":True,"verify":True,"cleanup":True},
            "oracle":"existing FolioRelay T6 oracle",
            "receipt_contract":"truenas-capsule-execution/v1",
            "retry_policy":"read-only-reconcile",
            "mutating":True,
            "cleanup_required":True,
            "dependencies":[],
        }
        manifest = {
            "schema":"truenas-session/v1",
            "session_id":"tn-26-beta3-single-equivalence-001",
            "version":"26.0.0-BETA.3",
            "authority":{"repository":"SemperSupra/agent-dispatch-private","issue":480},
            "budget":{"guest_memory_mib":8192,"download_mib":128,"timeout_minutes":10},
            "pool":{"name":"rdtepool","data_disks":2},
            "capsules":[capsule],
        }
        manifest["manifest_sha256"] = manifest_mod.manifest_digest(manifest)
        manifest_path = root / "manifest.json"
        manifest_path.write_text(json.dumps(manifest)+"\n", encoding="utf-8")

        context = root / "context.json"
        context.write_text(json.dumps({
            "schema":"truenas-capsule-context/v1",
            "manifest_sha256":manifest["manifest_sha256"],
            "host":"127.0.0.1",
            "middleware_port":18000,
            "password_file":str(password),
            "tls":False,
            "providers":{
                "foliorelay-t6":{
                    "control_dir":str(control),
                    "foundry_commit":"1"*40,
                    "ports":{"control":18102,"ipp":18103,"observer":18104},
                    "observer_binary":str(observer),"target_version":"26.0.0-BETA.3",
                    "expected_system_version":"TrueNAS-26.0.0-BETA.3",
                }
            },
        })+"\n", encoding="utf-8")

        wrapper = root / "executor"
        executor_script = ROOT / "scripts" / "truenas_existing_probe_capsule_executor.py"
        wrapper.write_text(
            f"#!/bin/sh\nexec {sys.executable} {executor_script} \"$@\"\n",
            encoding="utf-8",
        )
        wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)

        result = session_runner.run_session(
            manifest_path,
            targets,
            providers,
            wrapper,
            context,
            root / "receipts",
        )
        self.assertEqual(result["classification"], "SESSION_CLEAN")
        self.assertTrue(result["session_clean"])
        self.assertFalse(result["product_acceptance_inferred"])
        self.assertEqual(len(result["capsules"]), 1)
        self.assertEqual(result["capsules"][0]["verdict"], "SUPPORTED")
        self.assertTrue(result["capsules"][0]["cleanup_satisfied"])
        self.assertTrue(result["capsules"][0]["platform_healthy"])

    def test_nonzero_with_supported_receipt_is_not_a_pass(self):
        _, descriptor, _ = self.fixture("foliorelay-t6")
        receipt = exe.wrap_receipt(descriptor, {"classification": "SUPPORTED", "oracleSatisfied": True}, 7, "")
        self.assertEqual(receipt["verdict"], "HARNESS_FAILURE")
        self.assertFalse(receipt["cleanup_satisfied"])
        self.assertFalse(receipt["platform_healthy"])

    def test_stale_missing_or_malformed_context_manifest_refused(self):
        for provider in exe.PROVIDER_PORT_ARGS:
            for value in (None, "b"*64, "a"*63, "A"*64, True, ["a"*64]):
                with self.subTest(provider=provider,value=value):
                    root, descriptor, context = self.fixture(provider)
                    if value is None:
                        context.pop("manifest_sha256")
                    else:
                        context["manifest_sha256"] = value
                    with self.assertRaisesRegex(SessionError, "context manifest identity mismatch"):
                        exe.build_probe_command(descriptor, context, root / "receipt.json")

    def test_equal_but_invalid_manifest_identity_refused(self):
        for value in ("not-a-sha", "A"*64, None, 42):
            with self.subTest(value=value):
                root, descriptor, context = self.fixture("litellm-t6")
                descriptor["manifest_sha256"] = context["manifest_sha256"] = value
                with self.assertRaisesRegex(SessionError, "context manifest identity mismatch"):
                    exe.build_probe_command(descriptor, context, root / "receipt.json")

    def test_actual_single_capsule_context_builder_preserves_binding(self):
        harness = (ROOT / "scripts/gha_kvm_truenas_rdte.sh").read_text()
        builder = harness.split("  python3 - \"$SESSION_CONTEXT\" <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        for provider in exe.PROVIDER_PORT_ARGS:
            with self.subTest(provider=provider):
                root, descriptor, ctx = self.fixture(provider)
                selector = provider.removesuffix("-t6")
                version = "25.04.1" if provider == "minecraft-paper-t6" else "26.0.0-BETA.3"
                binding = ctx["providers"][provider]
                lowered = {"schema": "truenas-single-capsule-lowering/v1",
                           "provider": provider, "existing_selector": selector,
                           "version": version, "manifest_sha256": descriptor["manifest_sha256"]}
                env = dict(os.environ, SCTX_PRODUCT=selector, SCTX_LOWERED=json.dumps(lowered),
                    SCTX_TARGET_VERSION=version, SCTX_TARGET_SYSTEM="TrueNAS-"+version,
                    SCTX_MIDDLEWARE_PORT=str(ctx["middleware_port"]),
                    SCTX_PASSWORD_FILE=ctx["password_file"], SCTX_TLS="true",
                    SCTX_CONTROL_DIR=binding["control_dir"], SCTX_FOUNDRY_COMMIT=binding["foundry_commit"],
                    SCTX_LITELLM_PORT="18100", SCTX_GARM_PORT="18101",
                    SCTX_FOLIO_CONTROL="18102", SCTX_FOLIO_IPP="18103", SCTX_FOLIO_OBSERVER="18104",
                    SCTX_FOLIO_OBSERVER_BINARY=str(root/"observer"),
                    SCTX_MINECRAFT_STATUS_PORT="18105",
                    SCTX_MINECRAFT_ORACLE=str(root/"minecraft_java_status_oracle.py"))
                out = root/"built.json"
                subprocess.run([sys.executable, "-c", builder, str(out)], env=env, check=True,
                               capture_output=True, timeout=5)
                built = json.loads(out.read_text())
                self.assertEqual(built, ctx)
                exe.build_probe_command(descriptor, built, root/"receipt.json")
                for field, value in (("provider","wrong-t6"),("existing_selector","wrong"),
                                     ("version","wrong"),("schema","wrong")):
                    invalid = dict(lowered, **{field:value})
                    bad = root/("bad-"+field+".json")
                    cp = subprocess.run([sys.executable, "-c", builder, str(bad)],
                        env=dict(env,SCTX_LOWERED=json.dumps(invalid)), capture_output=True, timeout=5)
                    self.assertNotEqual(cp.returncode,0)
                    self.assertFalse(bad.exists())

    def test_remote_host_is_not_admitted(self):
        root, descriptor, context = self.fixture("garm-t6")
        context["host"] = "example.invalid"
        with self.assertRaisesRegex(SessionError, "local disposable"):
            exe.build_probe_command(descriptor, context, root / "receipt.json")

    def test_foliorelay_observer_artifact_required(self):
        root, descriptor, context = self.fixture("foliorelay-t6")
        context["providers"]["foliorelay-t6"]["observer_binary"] = str(root / "absent")
        with self.assertRaisesRegex(SessionError, "observer artifact"):
            exe.build_probe_command(descriptor, context, root / "receipt.json")

    def test_duplicate_forwarding_ports_refused(self):
        root, descriptor, context = self.fixture("foliorelay-t6")
        context["providers"]["foliorelay-t6"]["ports"]["observer"] = 18102
        with self.assertRaisesRegex(SessionError, "port collision"):
            exe.build_probe_command(descriptor, context, root / "receipt.json")

    def test_context_requires_exact_provider_binding(self):
        root, descriptor, context = self.fixture("garm-t6")
        context["providers"] = {}
        with self.assertRaisesRegex(SessionError, "no provider binding"):
            exe.build_probe_command(descriptor, context, root / "receipt.json")


if __name__ == "__main__":
    unittest.main()
