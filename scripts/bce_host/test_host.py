"""Offline resource fixtures and an actual loopback-only process lifecycle."""
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bce_host as h
import placement as p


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


class Placement(unittest.TestCase):
    def test_service_args_supplementary_groups(self):
        dev = SimpleNamespace(st_mode=0o20660, st_uid=0, st_gid=108)
        with patch.object(os, "access", return_value=False), \
             patch.object(os, "lstat", return_value=dev), \
             patch.object(p.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=108)):
            args = p.service_args("bce-123-1.service")
        self.assertIn("--property=SupplementaryGroups=kvm", args)
        with patch.object(os, "access", return_value=True):
            args = p.service_args("bce-123-1.service")
        self.assertFalse(any(a.startswith("--property=SupplementaryGroups=") for a in args))
        self.assertIn("--property=DeviceAllow=/dev/kvm rw", args)
        self.assertIn("--property=PrivateDevices=no", args)

    def test_service_args_runtime_max_sec_and_command(self):
        with patch.object(os, "access", return_value=True):
            default_args = p.service_args("bce-123-1.service")
            self.assertIn("--property=RuntimeMaxSec=60", default_args)
            sep = default_args.index("--")
            self.assertEqual(
                default_args[sep + 1:],
                ["/usr/bin/python3", "-IB", str(Path(p.__file__).resolve()), "--child", "bce-123-1.service"],
            )
            custom_args = p.service_args(
                "bce-123-1.service",
                runtime_max_sec=3600,
                command=["/usr/bin/qemu-system-x86_64", "-version"],
            )
            self.assertIn("--property=RuntimeMaxSec=3600", custom_args)
            sep = custom_args.index("--")
            self.assertEqual(custom_args[sep + 1:], ["/usr/bin/qemu-system-x86_64", "-version"])
            for bad_sec in (0, -1, True, 60.0, "60"):
                with self.subTest(bad_sec=bad_sec), self.assertRaisesRegex(ValueError, "invalid_runtime_max_sec"):
                    p.service_args("bce-123-1.service", runtime_max_sec=bad_sec)
            for bad_cmd in ([], "/bin/true", [""]):
                with self.subTest(bad_cmd=bad_cmd), self.assertRaisesRegex(ValueError, "invalid_command"):
                    p.service_args("bce-123-1.service", command=bad_cmd)

    def test_refuse_unverified_device(self):
        for mode, uid, gid, group in [(0o100660, 0, 108, 108), (0o20660, 1, 108, 108),
                                      (0o20660, 0, 108, 109), (0o20660, 0, 0, 0),
                                      (0o20600, 0, 108, 108)]:
            dev = SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)
            with self.subTest(dev=dev), patch.object(os, "access", return_value=False), \
                 patch.object(os, "lstat", return_value=dev), \
                 patch.object(p.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=group)), \
                 self.assertRaisesRegex(ValueError, "kvm_group_unavailable"):
                p.service_args("bce-123-1.service")

    def test_child_error_sanitized(self):
        with patch.object(h, "group", return_value=h.ROOT / "other"):
            buf = io.StringIO()
            with patch.object(sys, "stdout", buf), self.assertRaises(SystemExit) as ctx:
                p.child("bce-123-1.service")
            self.assertEqual(ctx.exception.code, 3)
            self.assertEqual(json.loads(buf.getvalue()),
                             {"stage": "child", "step": "check_cgroup", "error": "ValueError", "label": "placement"})

        leaf = h.ROOT / "system.slice/bce-123-1.service"
        with patch.object(h, "group", return_value=leaf), \
             patch.object(os, "getuid", return_value=1001), \
             patch.object(os, "sched_getaffinity", return_value={0, 1}), \
             patch.object(h, "headroom", return_value=11 * h.GIB), \
             patch("builtins.open", side_effect=PermissionError(13, "Permission denied")):
            buf = io.StringIO()
            with patch.object(sys, "stdout", buf), self.assertRaises(SystemExit) as ctx:
                p.child("bce-123-1.service")
            self.assertEqual(ctx.exception.code, 3)
            self.assertEqual(json.loads(buf.getvalue()),
                             {"stage": "child", "step": "open_kvm", "error": "PermissionError", "errno": 13})

    def test_main_called_process_error_stages(self):
        cases = [
            ("sudo", subprocess.CalledProcessError(1, ["sudo"], stderr=b"sudo: a password is required\n"),
             "sudo_failed", None),
            ("systemd", subprocess.CalledProcessError(1, ["sudo"], stderr=b"Failed to start transient service unit\n"),
             "systemd_run_failed", None),
            ("child", subprocess.CalledProcessError(
                3, ["sudo"], output=json.dumps({"stage": "child", "step": "open_kvm", "error": "PermissionError", "errno": 13}).encode()),
             "child_failed", {"stage": "child", "step": "open_kvm", "error": "PermissionError", "errno": 13}),
        ]
        env = {"RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_ARCH": "X64",
               "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1"}
        distro = {"ID": "ubuntu", "VERSION_ID": "26.04"}
        for name, exc, expected_reason, expected_child in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp, \
                 patch.dict(os.environ, dict(env, RUNNER_TEMP=tmp), clear=True), \
                 patch.object(h, "preflight", return_value={"failed": []}), \
                 patch.object(p.platform, "freedesktop_os_release", return_value=distro), \
                 patch.object(os, "getuid", return_value=1001), \
                 patch.object(h, "absent", return_value=True), \
                 patch.object(os, "access", return_value=True), \
                 patch.object(p.subprocess, "run", side_effect=exc):
                buf = io.StringIO()
                with patch.object(sys, "stdout", buf):
                    rc = p.main()
                self.assertEqual(rc, 2)
                report = json.loads(buf.getvalue())
                self.assertEqual(report["failure"], "CalledProcessError")
                self.assertEqual(report["returncode"], exc.returncode)
                self.assertEqual(report["reason"], expected_reason)
                self.assertEqual(report.get("child_error"), expected_child)


if __name__ == "__main__":
    unittest.main()
