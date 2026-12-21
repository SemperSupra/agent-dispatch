"""Offline unit tests for BCE guest qualification entrypoint wiring."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bce_guest_qual as q
import bce_host as h
import placement as p


class GuestQualTests(unittest.TestCase):
    def _write_manifest(self, root, *, approved=True, route="bce-retained",
                        create_image=True, bad_sha=False):
        image = root / "guest.img"
        if create_image:
            image.write_bytes(b"guest-image-bytes")
            digest = hashlib.sha256(b"guest-image-bytes").hexdigest()
        else:
            image.unlink(missing_ok=True)
            digest = "0" * 64
        if bad_sha:
            digest = "f" * 64
        manifest = root / "manifest.json"
        manifest.write_text(json.dumps({
            "approved": approved,
            "occurrence_id": "occ-480-test",
            "capsule_route": route,
            "image": str(image),
            "image_sha256": digest,
        }), encoding="utf-8")
        return manifest

    def test_netdev_80_443_15431_wiring_and_retained_route(self):
        with patch.object(h, "port_free", return_value=True):
            info = q.check_retained_route("bce-retained", 18080, 18443)
        self.assertEqual(info["route"], "bce-retained")
        self.assertEqual(info["ports"], [18080, 18443, h.PORT])
        self.assertEqual(
            info["netdev"],
            "user,id=net0,hostfwd=tcp:127.0.0.1:18080-:80,"
            "hostfwd=tcp:127.0.0.1:18443-:443,hostfwd=tcp:127.0.0.1:15431-:15431",
        )
        with self.assertRaisesRegex(ValueError, "unapproved_capsule_route"):
            q.check_retained_route("other-route", 18080, 18443)
        with patch.object(h, "port_free", return_value=False):
            with self.assertRaisesRegex(ValueError, "ports_in_use"):
                q.check_retained_route("bce-retained", 18080, 18443)

    def test_unit_service_args_kvm_wiring(self):
        dev = SimpleNamespace(st_mode=0o20660, st_uid=0, st_gid=108)
        with patch.object(os, "access", return_value=False), \
             patch.object(os, "lstat", return_value=dev), \
             patch.object(p.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=108)):
            args = q.unit_service_args("bce-480-1.service")
        self.assertIn("--property=SupplementaryGroups=kvm", args)
        self.assertIn("--property=DeviceAllow=/dev/kvm rw", args)
        self.assertIn("--property=PrivateDevices=no", args)
        self.assertIn("--property=RuntimeMaxSec=3600", args)
        with patch.object(os, "access", return_value=True):
            custom = q.unit_service_args(
                "bce-480-1.service",
                runtime_max_sec=3300,
                command=["/usr/bin/qemu-system-x86_64", "-nographic"],
            )
        self.assertIn("--property=RuntimeMaxSec=3300", custom)
        sep = custom.index("--")
        self.assertEqual(custom[sep + 1:], ["/usr/bin/qemu-system-x86_64", "-nographic"])

    def test_client_deadline_and_refusals(self):
        calls = []

        def ok_runner(cmd, *, timeout, check, stdout, stderr):
            calls.append((cmd, timeout))
            if "--target" in cmd:
                return SimpleNamespace(stdout=json.dumps({"consumed": True}).encode())
            return SimpleNamespace(stdout=json.dumps({"items": [], "count": 0}).encode())

        client = q.Client(["consume-bin"], ["observe-bin"], deadline_s=5.0, runner=ok_runner)
        consumed = client.consume("occ-480-test", timeout_s=2.0)
        self.assertTrue(consumed["consumed"])
        self.assertEqual(calls[0][0], ["consume-bin", "--target", "occ-480-test"])
        self.assertLessEqual(calls[0][1], 2.0)
        inv = q.verify_empty_inventory(client)
        self.assertEqual(inv["items"], [])

        with patch.object(q.time, "monotonic", side_effect=[100.0, 106.0]):
            expired = q.Client(["consume-bin"], ["observe-bin"], deadline_s=5.0, runner=ok_runner)
            with self.assertRaisesRegex(TimeoutError, "deadline_expired"):
                expired.consume("occ-480-test")

        def refused_runner(cmd, *, timeout, check, stdout, stderr):
            if "--target" in cmd:
                return SimpleNamespace(stdout=json.dumps({"consumed": False}).encode())
            return SimpleNamespace(stdout=json.dumps({"items": ["stale"], "count": 1}).encode())

        refused_client = q.Client(["c"], ["o"], deadline_s=5.0, runner=refused_runner)
        with self.assertRaisesRegex(ValueError, "consume_refused"):
            refused_client.consume("occ-480-test")
        with self.assertRaisesRegex(ValueError, "non_empty_inventory"):
            q.verify_empty_inventory(refused_client)

    def test_post_pull_reverse_order_retirement_and_observer(self):
        events = []
        acquired = [
            ("scratch_state", lambda: events.append("scratch_state")),
            ("unit_process", lambda: events.append("unit_process")),
            ("guest_session", lambda: events.append("guest_session")),
        ]
        binding = SimpleNamespace(fd=1)
        with patch.object(h, "retirement", return_value={"host_retired": True, "checks": {}}):
            res = q.retire_reverse_order(acquired, binding)
        self.assertEqual(events, ["guest_session", "unit_process", "scratch_state"])
        self.assertEqual(res["order"], ["guest_session", "unit_process", "scratch_state"])
        self.assertTrue(res["host_retirement"]["host_retired"])

        with patch.object(h, "retirement", return_value={"host_retired": False, "checks": {}}):
            with self.assertRaisesRegex(ValueError, "host_retirement_failed"):
                q.retire_reverse_order(acquired, binding)

    def test_fail_closed_hold_on_missing_or_invalid_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with patch.object(h, "preflight", return_value={"failed": []}):
                buf = io.StringIO()
                with patch.object(sys, "stdout", buf):
                    rc = q.main(["--state-dir", str(tmp_path)])
                self.assertEqual(rc, 2)
                report = json.loads(buf.getvalue())
                self.assertEqual(report["status"], "HOLD")
                self.assertFalse(report["guest_started"])
                self.assertFalse(report["launch_authorized"])
                self.assertEqual(report["reason"], "missing_guest_manifest")

                for kwargs, expected_reason in [
                    ({"approved": False}, "unapproved_guest_manifest"),
                    ({"route": "direct"}, "unapproved_capsule_route"),
                    ({"create_image": False}, "missing_guest_image"),
                    ({"bad_sha": True}, "image_sha256_mismatch"),
                ]:
                    with self.subTest(expected_reason=expected_reason):
                        manifest = self._write_manifest(tmp_path, **kwargs)
                        code, rep = q.run_qualification(manifest_path=manifest, state_dir=tmp_path)
                        self.assertEqual(code, 2)
                        self.assertEqual(rep["status"], "HOLD")
                        self.assertFalse(rep["guest_started"])
                        self.assertFalse(rep["launch_authorized"])
                        self.assertEqual(rep["reason"], expected_reason)

    def test_preflight_only_and_qualified_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with patch.object(h, "preflight", return_value={"failed": []}):
                code, rep = q.run_qualification(state_dir=tmp_path, preflight_only=True)
                self.assertEqual(code, 0)
                self.assertEqual(rep["status"], "PREFLIGHT_ONLY")
                self.assertFalse(rep["guest_started"])
                self.assertFalse(rep["launch_authorized"])

            manifest = self._write_manifest(tmp_path)
            events = []
            cleanup_steps = [
                ("scratch_state", lambda: events.append("scratch_state")),
                ("unit_process", lambda: events.append("unit_process")),
                ("guest_session", lambda: events.append("guest_session")),
            ]

            def runner(cmd, *, timeout, check, stdout, stderr):
                if "--target" in cmd:
                    events.append("consume")
                    return SimpleNamespace(stdout=json.dumps({"consumed": True}).encode())
                events.append("verify_empty_inventory")
                return SimpleNamespace(stdout=json.dumps({"items": [], "count": 0}).encode())

            def fake_retirement(binding):
                events.append("host_retirement")
                return {"host_retired": True, "checks": {}}

            client = q.Client(["c"], ["o"], deadline_s=10.0, runner=runner)
            with patch.object(h, "preflight", return_value={"failed": []}), \
                 patch.object(h, "port_free", return_value=True), \
                 patch.object(h, "attach", return_value=(SimpleNamespace(fd=1), {"kvm": True})), \
                 patch.object(h, "retirement", side_effect=fake_retirement):
                code, rep = q.run_qualification(
                    manifest_path=manifest,
                    state_dir=tmp_path,
                    client=client,
                    session=tmp_path,
                    leaf=h.ROOT / "system.slice/bce-480-1.service",
                    witness=SimpleNamespace(),
                    stock=SimpleNamespace(),
                    state=tmp_path,
                    cleanup_steps=cleanup_steps,
                )
            self.assertEqual(code, 0)
            self.assertEqual(rep["status"], "QUALIFIED")
            self.assertTrue(rep["guest_started"])
            self.assertTrue(rep["launch_authorized"])
            self.assertEqual(
                events,
                [
                    "consume",
                    "guest_session",
                    "unit_process",
                    "scratch_state",
                    "verify_empty_inventory",
                    "host_retirement",
                ],
            )
            self.assertEqual(rep["observer"]["items"], [])

    def test_cleanup_runs_when_consume_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest = self._write_manifest(tmp_path)
            events = []
            cleanup_steps = [
                ("scratch_state", lambda: events.append("scratch_state")),
                ("unit_process", lambda: events.append("unit_process")),
                ("guest_session", lambda: events.append("guest_session")),
            ]

            def failing_runner(cmd, *, timeout, check, stdout, stderr):
                if "--target" in cmd:
                    events.append("consume")
                    return SimpleNamespace(stdout=json.dumps({"consumed": False}).encode())
                events.append("verify_empty_inventory")
                return SimpleNamespace(stdout=json.dumps({"items": [], "count": 0}).encode())

            def fake_retirement(binding):
                events.append("host_retirement")
                return {"host_retired": True, "checks": {}}

            client = q.Client(["c"], ["o"], deadline_s=10.0, runner=failing_runner)
            with patch.object(h, "preflight", return_value={"failed": []}), \
                 patch.object(h, "port_free", return_value=True), \
                 patch.object(h, "attach", return_value=(SimpleNamespace(fd=1), {"kvm": True})), \
                 patch.object(h, "retirement", side_effect=fake_retirement):
                code, rep = q.run_qualification(
                    manifest_path=manifest,
                    state_dir=tmp_path,
                    client=client,
                    session=tmp_path,
                    leaf=h.ROOT / "system.slice/bce-480-1.service",
                    witness=SimpleNamespace(),
                    stock=SimpleNamespace(),
                    state=tmp_path,
                    cleanup_steps=cleanup_steps,
                )
            self.assertEqual(code, 2)
            self.assertEqual(rep["status"], "HOLD")
            self.assertEqual(rep["reason"], "consume_refused")
            self.assertNotIn("observer", rep)
            self.assertEqual(
                events,
                ["consume", "guest_session", "unit_process", "scratch_state", "host_retirement"],
            )


    def test_deadline_s_cli_and_fail_closed_guest_unconfigured(self):
        self.assertEqual(q.Client.DEFAULT_DEADLINE_S, 3000.0)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest = self._write_manifest(tmp_path)
            with patch.object(h, "preflight", return_value={"failed": []}), \
                 patch.object(h, "port_free", return_value=True):
                for bad_deadline in ("2999.9", "3600.1", "nan"):
                    with self.subTest(bad_deadline=bad_deadline):
                        buf = io.StringIO()
                        with patch.object(sys, "stdout", buf):
                            rc = q.main(["--preflight-only", "--state-dir", str(tmp_path),
                                         "--deadline-s", bad_deadline])
                        self.assertEqual(rc, 2)
                        rep = json.loads(buf.getvalue())
                        self.assertEqual(rep["status"], "HOLD")
                        self.assertFalse(rep["guest_started"])
                        self.assertFalse(rep["launch_authorized"])
                        self.assertEqual(rep["reason"], "invalid_deadline")

                buf = io.StringIO()
                with patch.object(sys, "stdout", buf):
                    rc = q.main(["--preflight-only", "--state-dir", str(tmp_path),
                                 "--deadline-s", "3600"])
                self.assertEqual(rc, 0)
                rep = json.loads(buf.getvalue())
                self.assertEqual(rep["status"], "PREFLIGHT_ONLY")
                self.assertEqual(rep["deadline_s"], 3600.0)

                buf = io.StringIO()
                with patch.object(sys, "stdout", buf):
                    rc = q.main(["--manifest", str(manifest), "--state-dir", str(tmp_path)])
                self.assertEqual(rc, 2)
                rep = json.loads(buf.getvalue())
                self.assertEqual(rep["status"], "HOLD")
                self.assertFalse(rep["guest_started"])
                self.assertFalse(rep["launch_authorized"])
                self.assertEqual(rep["deadline_s"], 3000.0)
                self.assertEqual(rep["reason"], "guest_runtime_unconfigured")

    def test_main_wires_guest_runtime_and_partial_flags_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_dir = tmp_path / "state"
            session_dir = tmp_path / "session"
            state_dir.mkdir()
            session_dir.mkdir()
            manifest = self._write_manifest(tmp_path)
            witness_file = tmp_path / "cre_qmp_witness.py"
            witness_file.write_text('WITNESS_MARKER = "witness-ok"\n', encoding="utf-8")
            stock_file = tmp_path / "truenas_outer_qemu_profile.py"
            stock_file.write_text('STOCK_MARKER = "stock-ok"\n', encoding="utf-8")

            captured = {}

            def fake_run_qualification(**kwargs):
                captured.update(kwargs)
                return 0, {"status": "QUALIFIED", "guest_started": True, "launch_authorized": True}

            buf = io.StringIO()
            with patch.dict(os.environ, {"GITHUB_RUN_ID": "480", "GITHUB_RUN_ATTEMPT": "1"}), \
                 patch.object(q, "run_qualification", side_effect=fake_run_qualification), \
                 patch.object(sys, "stdout", buf):
                rc = q.main([
                    "--manifest", str(manifest),
                    "--state-dir", str(state_dir),
                    "--consume-cmd", "/usr/bin/consume --mode=guest",
                    "--observe-cmd", json.dumps(["/usr/bin/observe", "--json"]),
                    "--session-dir", str(session_dir),
                    "--witness-module", str(witness_file),
                    "--stock-module", str(stock_file),
                    "--deadline-s", "3300",
                ])
            self.assertEqual(rc, 0)
            self.assertEqual(captured["manifest_path"], manifest)
            self.assertEqual(captured["state_dir"], state_dir)
            self.assertEqual(captured["deadline_s"], 3300.0)
            self.assertIsInstance(captured["client"], q.Client)
            self.assertEqual(captured["client"]._consume_cmd, ["/usr/bin/consume", "--mode=guest"])
            self.assertEqual(captured["client"]._observe_cmd, ["/usr/bin/observe", "--json"])
            self.assertEqual(captured["session"], session_dir)
            self.assertEqual(captured["leaf"], h.ROOT / "system.slice" / "bce-480-1.service")
            self.assertEqual(captured["witness"].WITNESS_MARKER, "witness-ok")
            self.assertEqual(captured["stock"].STOCK_MARKER, "stock-ok")
            self.assertEqual(captured["state"], state_dir)
            self.assertEqual(
                [name for name, _ in captured["cleanup_steps"]],
                ["scratch_state", "unit_process", "guest_session"],
            )
            self.assertTrue(all(callable(fn) for _, fn in captured["cleanup_steps"]))

            full_runtime_flags = [
                ("--consume-cmd", "/usr/bin/consume"),
                ("--observe-cmd", "/usr/bin/observe"),
                ("--session-dir", str(session_dir)),
                ("--witness-module", str(witness_file)),
                ("--stock-module", str(stock_file)),
            ]
            with patch.object(h, "preflight", return_value={"failed": []}), \
                 patch.object(h, "port_free", return_value=True):
                for omitted_idx in range(len(full_runtime_flags)):
                    omitted_flag = full_runtime_flags[omitted_idx][0]
                    with self.subTest(omitted_flag=omitted_flag):
                        argv = ["--manifest", str(manifest), "--state-dir", str(state_dir)]
                        for idx, (flag, val) in enumerate(full_runtime_flags):
                            if idx != omitted_idx:
                                argv.extend([flag, val])
                        out = io.StringIO()
                        with patch.object(sys, "stdout", out):
                            rc = q.main(argv)
                        self.assertEqual(rc, 2)
                        rep = json.loads(out.getvalue())
                        self.assertEqual(rep["status"], "HOLD")
                        self.assertFalse(rep["guest_started"])
                        self.assertFalse(rep["launch_authorized"])
                        self.assertEqual(rep["reason"], "guest_runtime_unconfigured")


if __name__ == "__main__":
    unittest.main()
