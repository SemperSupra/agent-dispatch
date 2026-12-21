"""Offline unit tests for BCE non-authorizing guest supervisor lifecycle helper."""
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
import bce_guest_qual as qual
import bce_guest_supervisor as sup
import bce_host as host


class _FakeClock:
    def __init__(self, *, step=0.1, on_sleep=None):
        self.now = 0.0
        self.step = step
        self.sleeps = []
        self.on_sleep = on_sleep

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds if seconds > 0 else self.step
        if self.on_sleep is not None:
            self.on_sleep(len(self.sleeps))


class _FakeProc:
    def __init__(self, *, poll_sequence=None, wait_raises=None):
        self.poll_sequence = list(poll_sequence) if poll_sequence is not None else [None]
        self.wait_raises = list(wait_raises) if wait_raises is not None else []
        self.terminated = False
        self.killed = False
        self.wait_calls = []
        self.stdin = _FakeStream()
        self.stdout = _FakeStream()
        self.stderr = _FakeStream()

    def poll(self):
        if len(self.poll_sequence) > 1:
            return self.poll_sequence.pop(0)
        return self.poll_sequence[0]

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        self.wait_calls.append(timeout)
        if self.wait_raises:
            exc = self.wait_raises.pop(0)
            if exc is not None:
                raise exc
        self.poll_sequence = [0]
        return 0


class _FakeStream:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class GuestSupervisorTests(unittest.TestCase):
    def _setup_workspace(self, root):
        session = root / "session"
        session.mkdir(mode=0o700)
        os.chmod(session, 0o700)
        state = root / "state"
        state.mkdir(mode=0o700)
        image = root / "guest.raw"
        image_bytes = b"guest-disk-image"
        image.write_bytes(image_bytes)
        digest = hashlib.sha256(image_bytes).hexdigest()
        manifest = root / "manifest.json"
        manifest.write_text(
            json.dumps(
                {
                    "approved": True,
                    "occurrence_id": "occ-test-1",
                    "capsule_route": qual.RETAINED_ROUTE,
                    "image": str(image),
                    "image_sha256": digest,
                }
            ),
            encoding="utf-8",
        )
        stock = SimpleNamespace(
            resolve=lambda profile_id: {
                "profile": profile_id,
                "executable": "/usr/bin/qemu-system-x86_64",
                "accelerator_requested": "kvm",
                "runtime_profile_admitted": True,
            }
        )
        return session, state, image, digest, manifest, stock

    def test_wait_for_qmp_and_observe_ready_after_poll(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = Path(tmp) / "session"
            session.mkdir(mode=0o700)

            def create_qmp_files(count):
                if count == 2:
                    (session / "qemu.pid").write_text("12345\n", encoding="utf-8")
                    (session / "qmp.sock").write_text("", encoding="utf-8")

            clock = _FakeClock(on_sleep=create_qmp_files)
            observe_calls = []

            def observe(sess, evidence):
                observe_calls.append(sess)
                evidence.update(peer_verified=True, kvm={"enabled": True}, status={"running": True})

            witness = SimpleNamespace(observe=observe)
            observed = sup.wait_for_qmp_and_observe(
                session,
                witness,
                timeout_s=5.0,
                poll_interval_s=0.25,
                monotonic=clock.monotonic,
                sleep=clock.sleep,
            )
            self.assertEqual(clock.sleeps, [0.25, 0.25])
            self.assertEqual(observe_calls, [session])
            self.assertEqual(
                observed,
                {"peer_verified": True, "kvm": {"enabled": True}, "status": {"running": True}},
            )

    def test_wait_for_qmp_and_observe_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            session = Path(tmp) / "session"
            session.mkdir(mode=0o700)
            (session / "qemu.pid").write_text("12345\n", encoding="utf-8")
            clock = _FakeClock()
            observe_calls = []
            witness = SimpleNamespace(
                observe=lambda sess, evidence: observe_calls.append((sess, evidence))
            )

            with self.assertRaisesRegex(TimeoutError, "qmp_ready_timeout"):
                sup.wait_for_qmp_and_observe(
                    session,
                    witness,
                    timeout_s=0.5,
                    poll_interval_s=0.2,
                    monotonic=clock.monotonic,
                    sleep=clock.sleep,
                )
            self.assertEqual(observe_calls, [])
            self.assertGreaterEqual(len(clock.sleeps), 2)

    def test_run_supervised_session_success_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            session, state, _, _, manifest, stock = self._setup_workspace(Path(tmp))
            (session / "qemu.pid").write_text("23456\n", encoding="utf-8")
            (session / "qmp.sock").write_text("", encoding="utf-8")

            def observe(sess, evidence):
                self.assertEqual(sess, session)
                evidence.update(peer_verified=True, status={"running": True})

            witness = SimpleNamespace(observe=observe)
            launched = []
            fake_proc = _FakeProc(poll_sequence=[0])

            def fake_popen(cmd, **kwargs):
                launched.append((cmd, kwargs))
                return fake_proc

            runner_calls = []

            def fake_qual_runner(**kwargs):
                runner_calls.append(kwargs)
                return 0, {"status": "QUALIFIED", "admission": "ADMITTED"}

            with patch.object(os, "access", return_value=True):
                code, report = sup.run_supervised_session(
                    manifest_path=manifest,
                    session_dir=session,
                    state_dir=state,
                    unit_name="bce-901-1.service",
                    witness_module=witness,
                    stock_module=stock,
                    consume_cmd=["/bin/true"],
                    observe_cmd=["/bin/true"],
                    deadline_s=3000.0,
                    qmp_timeout_s=5.0,
                    popen=fake_popen,
                    qual_runner=fake_qual_runner,
                )

            self.assertEqual(code, 0)
            self.assertEqual(report["status"], "QUALIFIED")
            self.assertEqual(report["admission"], "HELD")
            self.assertEqual(report["unit_name"], "bce-901-1.service")
            self.assertEqual(report["stock_executable"], "/usr/bin/qemu-system-x86_64")
            self.assertEqual(
                report["qmp_observed"], {"peer_verified": True, "status": {"running": True}}
            )

            self.assertEqual(len(launched), 1)
            cmd, popen_kwargs = launched[0]
            self.assertIn("--unit=bce-901-1.service", cmd)
            self.assertEqual(popen_kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(popen_kwargs["stdout"], subprocess.PIPE)
            self.assertEqual(popen_kwargs["stderr"], subprocess.PIPE)

            self.assertEqual(len(runner_calls), 1)
            r_kwargs = runner_calls[0]
            self.assertEqual(r_kwargs["manifest_path"], manifest)
            self.assertEqual(r_kwargs["state_dir"], state.resolve())
            self.assertEqual(r_kwargs["session"], session)
            self.assertEqual(r_kwargs["leaf"], host.ROOT / "system.slice" / "bce-901-1.service")
            self.assertIsInstance(r_kwargs["client"], qual.Client)
            self.assertEqual(r_kwargs["witness"], witness)
            self.assertEqual(r_kwargs["stock"], stock)
            self.assertEqual(r_kwargs["state"], state.resolve())
            self.assertEqual(len(r_kwargs["cleanup_steps"]), 3)

            self.assertFalse(fake_proc.terminated)
            self.assertTrue(fake_proc.stdin.closed)
            self.assertTrue(fake_proc.stdout.closed)
            self.assertTrue(fake_proc.stderr.closed)

    def test_run_supervised_session_terminates_process_on_observe_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            session, state, _, _, manifest, stock = self._setup_workspace(Path(tmp))
            (session / "qemu.pid").write_text("34567\n", encoding="utf-8")
            (session / "qmp.sock").write_text("", encoding="utf-8")

            def failing_observe(_sess, _evidence):
                raise ValueError("qmp_observe_failed")

            witness = SimpleNamespace(observe=failing_observe)
            fake_proc = _FakeProc(poll_sequence=[None])
            runner_called = False

            def fake_qual_runner(**_kwargs):
                nonlocal runner_called
                runner_called = True
                return 0, {}

            with patch.object(os, "access", return_value=True):
                with self.assertRaisesRegex(ValueError, "qmp_observe_failed"):
                    sup.run_supervised_session(
                        manifest_path=manifest,
                        session_dir=session,
                        state_dir=state,
                        unit_name="bce-902-1.service",
                        witness_module=witness,
                        stock_module=stock,
                        consume_cmd=["/bin/true"],
                        observe_cmd=["/bin/true"],
                        popen=lambda _cmd, **_kw: fake_proc,
                        qual_runner=fake_qual_runner,
                    )

            self.assertFalse(runner_called)
            self.assertTrue(fake_proc.terminated)
            self.assertFalse(fake_proc.killed)
            self.assertEqual(fake_proc.wait_calls, [10])
            self.assertTrue(fake_proc.stdin.closed)
            self.assertTrue(fake_proc.stdout.closed)
            self.assertTrue(fake_proc.stderr.closed)

    def test_run_supervised_session_kills_process_if_terminate_times_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            session, state, _, _, manifest, stock = self._setup_workspace(Path(tmp))
            (session / "qemu.pid").write_text("45678\n", encoding="utf-8")
            (session / "qmp.sock").write_text("", encoding="utf-8")

            def failing_observe(_sess, _evidence):
                raise RuntimeError("qmp_hang")

            witness = SimpleNamespace(observe=failing_observe)
            fake_proc = _FakeProc(
                poll_sequence=[None],
                wait_raises=[subprocess.TimeoutExpired(cmd="qemu", timeout=10), None],
            )

            with patch.object(os, "access", return_value=True):
                with self.assertRaisesRegex(RuntimeError, "qmp_hang"):
                    sup.run_supervised_session(
                        manifest_path=manifest,
                        session_dir=session,
                        state_dir=state,
                        unit_name="bce-903-1.service",
                        witness_module=witness,
                        stock_module=stock,
                        consume_cmd=["/bin/true"],
                        observe_cmd=["/bin/true"],
                        popen=lambda _cmd, **_kw: fake_proc,
                        qual_runner=lambda **_kw: (0, {}),
                    )

            self.assertTrue(fake_proc.terminated)
            self.assertTrue(fake_proc.killed)
            self.assertEqual(fake_proc.wait_calls, [10, 5])

    def _write_dummy_module(self, path, content="VALUE = 1\n"):
        path.write_text(content, encoding="utf-8")
        return path

    def test_cli_missing_or_bad_manifest_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            session = root / "session"
            session.mkdir(mode=0o700)
            os.chmod(session, 0o700)
            state = root / "state"
            state.mkdir(mode=0o700)
            witness = self._write_dummy_module(root / "witness.py")
            stock = self._write_dummy_module(root / "stock.py")
            bad_manifest = root / "bad_manifest.json"
            bad_manifest.write_text("{not-json", encoding="utf-8")

            for manifest_path, expected_reason in (
                (root / "missing.json", "missing_guest_manifest"),
                (bad_manifest, "invalid_guest_manifest"),
            ):
                with self.subTest(manifest=manifest_path.name):
                    buf = io.StringIO()
                    with patch.object(sys, "stdout", buf):
                        rc = sup.main(
                            [
                                "--manifest",
                                str(manifest_path),
                                "--session-dir",
                                str(session),
                                "--state-dir",
                                str(state),
                                "--unit-name",
                                "bce-904-1.service",
                                "--witness-module",
                                str(witness),
                                "--stock-module",
                                str(stock),
                                "--consume-cmd",
                                "/bin/true",
                                "--observe-cmd",
                                "/bin/true",
                            ]
                        )
                    self.assertEqual(rc, 2)
                    report = json.loads(buf.getvalue())
                    self.assertEqual(report["admission"], "HELD")
                    self.assertFalse(report["launch_authorized"])
                    self.assertFalse(report["guest_started"])
                    self.assertEqual(report["status"], "HOLD")
                    self.assertEqual(report["failure"], "ValueError")
                    self.assertEqual(report["reason"], expected_reason)

    def test_cli_mocked_run_supervised_session_success_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            session, state, _, _, manifest, _ = self._setup_workspace(root)
            witness = self._write_dummy_module(
                root / "witness.py", "def observe(s, e):\n    pass\n"
            )
            stock = self._write_dummy_module(
                root / "stock.py", "def resolve(p):\n    return {}\n"
            )
            captured = {}

            def fake_run_supervised_session(**kwargs):
                captured.update(kwargs)
                return 0, {
                    "status": "QUALIFIED",
                    "admission": "HELD",
                    "launch_authorized": True,
                    "guest_started": True,
                    "unit_name": kwargs["unit_name"],
                }

            buf = io.StringIO()
            with patch.object(sup, "run_supervised_session", side_effect=fake_run_supervised_session), \
                 patch.dict(os.environ, {"RUNNER_TEMP": str(state)}, clear=False), \
                 patch.object(sup.placement, "unit", return_value="bce-905-1.service"), \
                 patch.object(sys, "stdout", buf):
                rc = sup.main(
                    [
                        "--manifest",
                        str(manifest),
                        "--session-dir",
                        str(session),
                        "--witness-module",
                        str(witness),
                        "--stock-module",
                        str(stock),
                        "--consume-cmd",
                        "/usr/bin/consume --flag",
                        "--observe-cmd",
                        '["/usr/bin/observe", "--json"]',
                        "--http-port",
                        "18081",
                        "--https-port",
                        "18444",
                        "--deadline-s",
                        "3100",
                        "--qmp-timeout-s",
                        "15",
                    ]
                )

            self.assertEqual(rc, 0)
            report = json.loads(buf.getvalue())
            self.assertEqual(report["status"], "QUALIFIED")
            self.assertEqual(report["admission"], "HELD")
            self.assertEqual(report["unit_name"], "bce-905-1.service")
            self.assertEqual(captured["manifest_path"], manifest)
            self.assertEqual(captured["session_dir"], session)
            self.assertEqual(captured["state_dir"], state)
            self.assertEqual(captured["unit_name"], "bce-905-1.service")
            self.assertTrue(callable(captured["witness_module"].observe))
            self.assertTrue(callable(captured["stock_module"].resolve))
            self.assertEqual(captured["consume_cmd"], ["/usr/bin/consume", "--flag"])
            self.assertEqual(captured["observe_cmd"], ["/usr/bin/observe", "--json"])
            self.assertEqual(captured["http"], 18081)
            self.assertEqual(captured["https"], 18444)
            self.assertEqual(captured["deadline_s"], 3100.0)
            self.assertEqual(captured["qmp_timeout_s"], 15.0)


if __name__ == "__main__":
    unittest.main()
