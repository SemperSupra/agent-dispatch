#!/usr/bin/env python3
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import truenas_session_hot_native_observe as obs


class ForwardingWitnessTests(unittest.TestCase):
    def fixture(self, root):
        (root / "fd").mkdir()
        (root / "net").mkdir()
        (root / "cmdline").write_bytes(b"qemu\0-netdev\0user,id=net0,hostfwd=tcp:127.0.0.1:18080-:80,hostfwd=tcp:127.0.0.1:18081-:30401\0")
        (root / "fd/11").symlink_to("socket:[123]")
        (root / "fd/12").symlink_to("socket:[124]")
        (root / "net/tcp").write_text("header\n 0: 0100007F:46A0 00000000:0000 0A 0 0 0 0 0 123\n 1: 0100007F:46A1 00000000:0000 0A 0 0 0 0 0 124\n")

    def test_exact_owned_loopback_listeners(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self.fixture(root)
            with mock.patch.object(obs.pathlib, "Path", return_value=root):
                row = obs.forwarding_witness(123, {18080: 80, 18081: 30401})
            self.assertTrue(row["forwarding_verified"])
            self.assertFalse(row["raw_process_args_retained"])

    def test_foreign_listener_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self.fixture(root)
            (root / "fd/12").unlink()
            with mock.patch.object(obs.pathlib, "Path", return_value=root):
                with self.assertRaisesRegex(RuntimeError, "listener missing"):
                    obs.forwarding_witness(123, {18080: 80, 18081: 30401})

    def test_wrong_guest_port_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self.fixture(root)
            with mock.patch.object(obs.pathlib, "Path", return_value=root):
                with self.assertRaisesRegex(RuntimeError, "configuration mismatch"):
                    obs.forwarding_witness(123, {18080: 443, 18081: 30401})


if __name__ == "__main__":
    unittest.main()
