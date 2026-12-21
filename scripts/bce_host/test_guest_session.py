"""Offline unit tests for BCE non-authorizing guest session command builder."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bce_guest_session as gs
import bce_host as h
import placement as p


class GuestSessionTests(unittest.TestCase):
    def _make_session_and_image(self, root, *, mode=0o700, image_bytes=b"stock-guest-image"):
        session = root / "session"
        session.mkdir(mode=0o700)
        os.chmod(session, mode)
        image = root / "guest.raw"
        image.write_bytes(image_bytes)
        digest = hashlib.sha256(image_bytes).hexdigest()
        return session, image, digest

    def test_validate_session_dir_accepts_private_owned_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            session, _, _ = self._make_session_and_image(Path(tmp), mode=0o700)
            validated = gs.validate_session_dir(session)
            self.assertEqual(validated, session)

    def test_validate_session_dir_rejects_bad_permissions_symlink_owner_and_non_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            session, image, _ = self._make_session_and_image(root, mode=0o700)

            for bad_mode in (0o755, 0o750, 0o701, 0o500):
                os.chmod(session, bad_mode)
                with self.assertRaisesRegex(ValueError, "session_dir_permissions"):
                    gs.validate_session_dir(session)
            os.chmod(session, 0o700)

            symlink_dir = root / "session-link"
            os.symlink(session, symlink_dir)
            with self.assertRaisesRegex(ValueError, "session_dir_symlink"):
                gs.validate_session_dir(symlink_dir)

            with self.assertRaisesRegex(ValueError, "session_dir_not_dir"):
                gs.validate_session_dir(image)

            with self.assertRaisesRegex(ValueError, "missing_session_dir"):
                gs.validate_session_dir(None)

            with self.assertRaises(FileNotFoundError):
                gs.validate_session_dir(root / "missing")

            with patch.object(os, "geteuid", return_value=os.geteuid() + 1):
                with self.assertRaisesRegex(ValueError, "session_dir_owner"):
                    gs.validate_session_dir(session)

    def test_validate_image_path_checks_regular_non_empty_and_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            session, image, digest = self._make_session_and_image(root)

            info = gs.validate_image_path(image, expected_sha256=digest.upper())
            self.assertEqual(info["path"], image)
            self.assertEqual(info["sha256"], digest)
            self.assertGreater(info["size_bytes"], 0)

            with self.assertRaisesRegex(ValueError, "image_sha256_mismatch"):
                gs.validate_image_path(image, expected_sha256="0" * 64)

            with self.assertRaisesRegex(ValueError, "invalid_expected_sha256"):
                gs.validate_image_path(image, expected_sha256="not-a-sha")

            empty = root / "empty.raw"
            empty.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "empty_image_path"):
                gs.validate_image_path(empty)

            image_link = root / "guest-link.raw"
            os.symlink(image, image_link)
            with self.assertRaisesRegex(ValueError, "image_path_symlink"):
                gs.validate_image_path(image_link)

            with self.assertRaisesRegex(ValueError, "invalid_image_path"):
                gs.validate_image_path(session)

            with self.assertRaisesRegex(ValueError, "missing_image_path"):
                gs.validate_image_path(None)

    def test_qemu_command_exact_flags_and_netdev_wiring(self):
        with tempfile.TemporaryDirectory() as tmp:
            session, image, digest = self._make_session_and_image(Path(tmp))
            cmd = gs.qemu_command(image, session, expected_sha256=digest)
            expected_netdev = (
                "user,id=net0,hostfwd=tcp:127.0.0.1:18080-:80,"
                f"hostfwd=tcp:127.0.0.1:18443-:443,hostfwd=tcp:127.0.0.1:{h.PORT}-:{h.PORT}"
            )
            self.assertEqual(
                cmd,
                [
                    "/usr/bin/qemu-system-x86_64",
                    "-machine",
                    "q35,accel=kvm",
                    "-m",
                    "8192",
                    "-smp",
                    "2",
                    "-nographic",
                    "-netdev",
                    expected_netdev,
                    "-device",
                    "virtio-net-pci,netdev=net0",
                    "-qmp",
                    f"unix:{session / 'qmp.sock'},server=on,wait=off",
                    "-pidfile",
                    str(session / "qemu.pid"),
                    "-drive",
                    f"file={image},if=virtio,format=raw,snapshot=on",
                ],
            )

            custom = gs.qemu_command(
                image,
                session,
                http=28080,
                https=28443,
                executable="/usr/local/bin/qemu-system-x86_64",
                memory_mib=4096,
                cpus=4,
            )
            self.assertEqual(custom[0], "/usr/local/bin/qemu-system-x86_64")
            self.assertEqual(custom[custom.index("-m") + 1], "4096")
            self.assertEqual(custom[custom.index("-smp") + 1], "4")
            self.assertEqual(custom[custom.index("-netdev") + 1], h.netdev(28080, 28443))

    def test_qemu_command_rejects_invalid_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            session, image, _ = self._make_session_and_image(root)
            with self.assertRaisesRegex(ValueError, "invalid_executable"):
                gs.qemu_command(image, session, executable="qemu-system-x86_64")
            for bad_mem in (0, -1, True):
                with self.assertRaisesRegex(ValueError, "invalid_memory_mib"):
                    gs.qemu_command(image, session, memory_mib=bad_mem)
            for bad_cpus in (0, -2, False):
                with self.assertRaisesRegex(ValueError, "invalid_cpus"):
                    gs.qemu_command(image, session, cpus=bad_cpus)
            with self.assertRaisesRegex(ValueError, "ports"):
                gs.qemu_command(image, session, http=h.PORT, https=18443)
            comma_img = root / "bad,guest.raw"
            comma_img.write_bytes(b"abc")
            with self.assertRaisesRegex(ValueError, "invalid_path_character"):
                gs.qemu_command(comma_img, session)

    def test_build_session_unit_command_and_stock_profile_wiring(self):
        with tempfile.TemporaryDirectory() as tmp:
            session, image, digest = self._make_session_and_image(Path(tmp))
            stock = SimpleNamespace(
                resolve=lambda profile_id: {
                    "profile": profile_id,
                    "executable": "/usr/bin/qemu-system-x86_64",
                    "accelerator_requested": "kvm",
                    "runtime_profile_admitted": True,
                }
            )
            dev = SimpleNamespace(st_mode=0o20660, st_uid=0, st_gid=108)
            real_lstat = os.lstat
            with patch.object(os, "access", return_value=False), \
                 patch.object(os, "lstat", side_effect=lambda path, *a, **kw: dev if str(path) == "/dev/kvm" else real_lstat(path, *a, **kw)), \
                 patch.object(p.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=108)):
                unit_cmd = gs.build_session_unit_command(
                    "bce-480-1.service",
                    image,
                    session,
                    stock_module=stock,
                    expected_sha256=digest,
                )
            self.assertEqual(unit_cmd[:3], ["sudo", "-n", "systemd-run"])
            self.assertIn("--unit=bce-480-1.service", unit_cmd)
            self.assertIn("--property=RuntimeMaxSec=3300", unit_cmd)
            self.assertIn("--property=SupplementaryGroups=kvm", unit_cmd)
            self.assertIn("--property=DeviceAllow=/dev/kvm rw", unit_cmd)
            self.assertIn("--property=PrivateDevices=no", unit_cmd)
            sep = unit_cmd.index("--")
            self.assertEqual(
                unit_cmd[sep + 1 :],
                gs.qemu_command(image, session, expected_sha256=digest),
            )

            with patch.object(os, "access", return_value=True):
                with self.assertRaisesRegex(ValueError, "executable_profile_mismatch"):
                    gs.build_session_unit_command(
                        "bce-480-1.service",
                        image,
                        session,
                        executable="/opt/other/qemu-system-x86_64",
                        stock_module=stock,
                    )
                with self.assertRaisesRegex(ValueError, "invalid_unit_name"):
                    gs.build_session_unit_command("bad/unit", image, session)

            bad_stock = SimpleNamespace(
                resolve=lambda _: {
                    "profile": "stock",
                    "executable": "/usr/bin/qemu-system-x86_64",
                    "accelerator_requested": "kvm",
                    "runtime_profile_admitted": False,
                }
            )
            with self.assertRaisesRegex(ValueError, "stock_profile_unadmitted"):
                gs.resolve_stock_executable(bad_stock)

    def test_plan_session_and_cli_never_authorize_or_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            session, image, digest = self._make_session_and_image(root)
            stock_file = root / "stock_stub.py"
            stock_file.write_text(
                "def resolve(profile_id):\n"
                "    return {\n"
                "        'profile': profile_id,\n"
                "        'executable': '/usr/bin/qemu-system-x86_64',\n"
                "        'accelerator_requested': 'kvm',\n"
                "        'runtime_profile_admitted': True,\n"
                "    }\n",
                encoding="utf-8",
            )
            with patch.object(os, "access", return_value=True):
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    code = gs.main(
                        [
                            "--unit-name",
                            "bce-480-1.service",
                            "--image-path",
                            str(image),
                            "--session-dir",
                            str(session),
                            "--expected-sha256",
                            digest,
                            "--stock-module",
                            str(stock_file),
                        ]
                    )
                self.assertEqual(code, 0)
                payload = json.loads(stdout.getvalue())
                self.assertFalse(payload["launch_authorized"])
                self.assertFalse(payload["guest_started"])
                self.assertEqual(payload["status"], "HOLD")
                self.assertEqual(payload["image_sha256"], digest)
                self.assertEqual(payload["qmp_socket"], str(session / "qmp.sock"))
                self.assertEqual(payload["pidfile"], str(session / "qemu.pid"))
                self.assertEqual(payload["stock_profile"]["profile"], "stock")

                os.chmod(session, 0o755)
                err_out = io.StringIO()
                with contextlib.redirect_stdout(err_out):
                    bad_code = gs.main(
                        [
                            "--unit-name",
                            "bce-480-1.service",
                            "--image-path",
                            str(image),
                            "--session-dir",
                            str(session),
                        ]
                    )
                self.assertEqual(bad_code, 2)
                err_payload = json.loads(err_out.getvalue())
                self.assertFalse(err_payload["launch_authorized"])
                self.assertFalse(err_payload["guest_started"])
                self.assertEqual(err_payload["status"], "HOLD")
                self.assertEqual(err_payload["reason"], "session_dir_permissions")


if __name__ == "__main__":
    unittest.main(verbosity=2)
