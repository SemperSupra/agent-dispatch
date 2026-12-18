"""Offline resource fixtures and an actual loopback-only process lifecycle."""
from dataclasses import replace
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bce_host as h


class Host(unittest.TestCase):
    def test_policy(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(h, "ROOT", Path(tmp)):
            leaf = Path(tmp) / "unit"
            leaf.mkdir()
            values = {"memory.max": str(h.MAX_RAM), "memory.swap.max": "0",
                      "cpu.max": "200000 100000", "pids.max": "512",
                      "memory.events": "max 0\noom 0\noom_kill 0", "pids.events": "max 0",
                      "memory.peak": "4000", "pids.current": "1"}
            for key, value in values.items():
                (leaf / key).write_text(value)
            self.assertEqual(h.counters(leaf)["memory_peak_bytes"], 4000)
            for key in values:
                with self.subTest(key=key):
                    (leaf / key).write_text("max")
                    with self.assertRaises(ValueError):
                        h.counters(leaf)
                    (leaf / key).write_text(values[key])

    def test_ancestors(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(h, "ROOT", Path(tmp)):
            parent = Path(tmp) / "parent"
            leaf = parent / "unit"
            leaf.mkdir(parents=True)
            for path in (parent, leaf):
                for key, value in {"memory.max": "max", "memory.high": "max",
                                   "memory.current": "10", "cpu.max": "max 100000",
                                   "pids.max": "max", "pids.current": "1"}.items():
                    (path / key).write_text(value)
            (parent / "memory.high").write_text("90")
            self.assertEqual(h.headroom(leaf, 100), 80)
            for key, value in (("cpu.max", "199999 100000"), ("pids.max", "512")):
                original = (parent / key).read_text()
                (parent / key).write_text(value)
                with self.assertRaises(ValueError):
                    h.headroom(leaf, 100)
                (parent / key).write_text(original)

    def test_process(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(h, "ROOT", Path(tmp)):
            state = Path(tmp) / "state"
            state.mkdir()
            leaf = h.ROOT / "system.slice/bce-123-1.service"
            leaf.mkdir(parents=True)
            with socket.socket() as a, socket.socket() as b, socket.socket() as c:
                for sock, port in zip((a, b, c), (0, 0, h.PORT), strict=True):
                    sock.bind(("127.0.0.1", port))
                    sock.listen()
                http, https = a.getsockname()[1], b.getsockname()[1]
                child = subprocess.Popen([sys.executable, "-IB", "-c",
                    "import sys; print(1, flush=True); sys.stdin.read()", "-netdev", h.netdev(http, https)],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, pass_fds=(a.fileno(), b.fileno(), c.fileno()))
            with child:
                fd = os.pidfd_open(child.pid)
                try:
                    self.assertEqual(child.stdout.readline(), b"1\n")
                    h.check_owner(child.pid, http, https)
                    with self.assertRaises(ValueError):
                        h.check_owner(child.pid, https, http)
                    raw = Path(f"/proc/{child.pid}/stat").read_text()
                    identity = dict(pid=child.pid, start_ticks=int(raw[raw.rindex(")") + 2:].split()[19]))
                    with patch.object(h, "group", return_value=leaf):
                        with self.assertRaisesRegex(ValueError, "wrong_pidfd"):
                            h.pin(fd, dict(identity, pid=os.getpid()), leaf, state, http, https)
                        binding = h.pin(fd, identity, leaf, state, http, https)
                    self.addCleanup(os.close, binding.fd)
                    foreign = os.pidfd_open(os.getpid())
                    self.addCleanup(os.close, foreign)
                    with self.assertRaisesRegex(ValueError, "replaced_pidfd"):
                        h.retirement(replace(binding, fd=foreign))
                    before = h.retirement(binding)
                    self.assertFalse(before["host_retired"])
                    for key in ("process_exited", "ports_free", "scratch_absent"):
                        self.assertFalse(before["checks"][key])
                    child.stdin.close()
                    self.assertEqual(child.wait(timeout=5), 0)
                    state.rmdir()
                    with patch.object(h, "group", return_value=h.ROOT):
                        self.assertFalse(h.retirement(binding)["host_retired"])
                        leaf.rmdir()
                        self.assertTrue(h.retirement(binding)["host_retired"])
                    after = h.retirement(binding)
                    self.assertFalse(after["host_retired"])
                    print(after)
                    for key in ("process_exited", "ports_free", "scratch_absent"):
                        self.assertTrue(after["checks"][key])
                finally:
                    os.close(fd)
                    child.stdin.close()
                    if child.poll() is None:
                        child.terminate()


if __name__ == "__main__":
    unittest.main()
