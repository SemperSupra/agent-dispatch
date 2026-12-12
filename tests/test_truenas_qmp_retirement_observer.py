"""Native owned-child fixtures; no QEMU, guest, credentials, or provider calls."""
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from cre_qmp_witness import incarnation
from truenas_qmp_retirement_observer import observe_owned_session, ObservationError

FIXTURE = r"""
import json, os, socket, sys
path, behavior = sys.argv[1:]
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
    listener.settimeout(8)
    listener.bind(path)
    listener.listen(1)
    print("READY", flush=True)
    conn, _ = listener.accept()
    with conn:
        conn.settimeout(8)
        try:
            with conn.makefile("rwb") as stream:
                stream.write(b'{"QMP":{"version":{},"capabilities":[]}}\n')
                stream.flush()
                for line in stream:
                    command = json.loads(line)
                    name = command.get("execute")
                    if name == "qmp_capabilities":
                        result = {}
                    elif name == "query-kvm":
                        result = {"enabled": "true" if behavior == "malformed" else behavior != "not-ready"}
                    elif name == "query-status":
                        result = {"running": behavior != "not-ready"}
                    else:
                        raise ValueError("unexpected command")
                    stream.write((json.dumps({"return":result,"id":command["id"]})+"\n").encode())
                    stream.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass
    sys.stdin.buffer.read(1)
if behavior != "retain":
    os.unlink(path)
"""


class Child:
    def __init__(self, path, behavior):
        self.p = subprocess.Popen([sys.executable, "-u", "-c", FIXTURE,
                                   str(path / "qmp.sock"), behavior],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL)
        try:
            ready = select.select([self.p.stdout], [], [], 5)[0]
            if not ready or self.p.stdout.readline() != b"READY\n":
                raise RuntimeError("fixture not ready")
            self.identity = {"pid": self.p.pid, "start_ticks": incarnation(self.p.pid)}
        except BaseException:
            self.close()
            raise

    def finish(self):
        self.p.stdin.write(b"x")
        self.p.stdin.flush()
        self.p.stdin.close()

    def close(self):
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait(timeout=3)
        if self.p.stdin is not None and not self.p.stdin.closed:
            self.p.stdin.close()
        if self.p.stdout is not None:
            self.p.stdout.close()


@unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open"), "Linux pidfd required")
class RetirementTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)
        self.occurrence = "b" * 64

    def child(self, behavior="normal"):
        child = Child(self.path, behavior)
        self.addCleanup(child.close)
        return child

    def observe(self, child, phase="installed", identity=None, occurrence=None, path=None):
        return observe_owned_session(path or self.path, identity if identity is not None else child.identity,
                                     self.occurrence if occurrence is None else occurrence, phase)

    def test_exit_is_not_proc_record_removal(self):
        child = self.child()
        with self.observe(child) as witness:
            before = witness.sample()
            self.assertEqual(before["classification"], "EXIT_NOT_OBSERVED")
            self.assertTrue(before["qmp_peer_verified"])
            self.assertTrue(before["qmp_reported_running"])
            self.assertTrue(before["qmp_reported_kvm_enabled"])
            child.finish()
            exited = witness.sample(5)
            self.assertTrue(exited["process_exit_observed"])
            self.assertEqual(exited["proc_record_state"], "ORIGINAL_PRESENT")
            self.assertEqual(exited["classification"], "EXIT_OBSERVED_PROCESS_RECORD_PRESENT")
            self.assertEqual(child.p.wait(timeout=5), 0)
            reaped = witness.sample()
            self.assertEqual(reaped["proc_record_state"], "ABSENT")
            self.assertEqual(reaped["owned_endpoint_state"], "ABSENT")
            self.assertEqual(reaped["classification"], "SCOPED_EXIT_AND_ENDPOINT_ABSENCE_REPORTED")
            self.assertEqual(before["process_binding_sha256"], reaped["process_binding_sha256"])
            self.assertLessEqual(reaped["sample_started_monotonic_ns"], reaped["sample_finished_monotonic_ns"])
            for flag in ("trusted_source_custody_attested", "native_guest_execution_verified",
                         "native_kvm_effect_verified", "full_retirement_proven", "native_admission_inferred"):
                self.assertIs(reaped[flag], False)
            for raw in ("pid", "start_ticks", "path", "socket", "command", "environment"):
                self.assertNotIn(raw, reaped)

    def test_stale_socket_not_retired(self):
        child = self.child("retain")
        with self.observe(child) as witness:
            child.finish()
            child.p.wait(timeout=5)
            result = witness.sample()
            self.assertTrue(result["process_exit_observed"])
            self.assertEqual(result["owned_endpoint_state"], "ORIGINAL_SOCKET_PRESENT")
            self.assertEqual(result["classification"], "SCOPED_RETIREMENT_INCOMPLETE_OR_UNKNOWN")

    def test_replacement_endpoint_not_retired(self):
        child = self.child()
        with self.observe(child) as witness:
            child.finish()
            child.p.wait(timeout=5)
            (self.path / "qmp.sock").write_text("replacement", encoding="utf-8")
            result = witness.sample()
            self.assertEqual(result["owned_endpoint_state"], "OTHER_ENTRY_PRESENT")
            self.assertEqual(result["classification"], "SCOPED_RETIREMENT_INCOMPLETE_OR_UNKNOWN")

    def test_not_ready_separate_from_exit(self):
        child = self.child("not-ready")
        with self.observe(child) as witness:
            result = witness.sample()
            self.assertIs(result["qmp_reported_running"], False)
            self.assertIs(result["qmp_reported_kvm_enabled"], False)
            self.assertEqual(result["classification"], "EXIT_NOT_OBSERVED")

    def test_reject_wrong_incarnation(self):
        child = self.child()
        identity = dict(child.identity)
        identity["start_ticks"] += 1
        with self.assertRaisesRegex(ObservationError, "OWNED_QMP_OBSERVATION_REFUSED"):
            with self.observe(child, identity=identity):
                self.fail("unexpected observation")

    def test_reject_wrong_peer(self):
        child = self.child()
        identity = {"pid": os.getpid(), "start_ticks": incarnation(os.getpid())}
        with self.assertRaisesRegex(ObservationError, "OWNED_QMP_OBSERVATION_REFUSED"):
            with self.observe(child, identity=identity):
                self.fail("unexpected observation")

    def test_reject_malformed_qmp(self):
        child = self.child("malformed")
        with self.assertRaisesRegex(ObservationError, "QMP_REPORT_SHAPE_REFUSED"):
            with self.observe(child):
                self.fail("unexpected observation")

    def test_reject_phase_and_occurrence(self):
        child = self.child()
        for phase, occurrence in (("elsewhere", self.occurrence), ("installed", "0"*64),
                                  ("installed", "x"*64)):
            with self.assertRaisesRegex(ObservationError, "OCCURRENCE_BINDING_REFUSED"):
                with self.observe(child, phase=phase, occurrence=occurrence):
                    self.fail("unexpected observation")

    def test_reject_nonprivate_directory(self):
        child = self.child()
        os.chmod(self.path, 0o755)
        with self.assertRaisesRegex(ObservationError, "SESSION_DIRECTORY_REFUSED"):
            with self.observe(child):
                self.fail("unexpected observation")

    def test_timeout_and_closed_observer(self):
        child = self.child()
        with self.observe(child, phase="installer") as witness:
            for timeout in (True, -1, 31, 1.5):
                with self.assertRaisesRegex(ObservationError, "TIMEOUT_REFUSED"):
                    witness.sample(timeout)
            self.assertEqual(witness.sample()["phase"], "installer")
        with self.assertRaisesRegex(ObservationError, "OBSERVATION_CLOSED"):
            witness.sample()


if __name__ == "__main__":
    unittest.main()
