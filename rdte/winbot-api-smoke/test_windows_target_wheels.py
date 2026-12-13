import hashlib
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import windows_target_wheels as target


class WindowsTargetWheels(unittest.TestCase):
    def test_native_command_preserved(self):
        with patch.object(target.sys, "platform", "win32"), patch.object(target.sys, "version_info", (3, 12, 10)), patch.object(target.platform, "machine", return_value="AMD64"):
            command = target.install_command("lock.txt", "packages")
        self.assertEqual(command[1:], ["-m", "pip", "--isolated", "install", "--index-url", "https://pypi.org/simple", "--require-hashes", "--only-binary=:all:", "--no-compile", "--target", "packages", "-r", "lock.txt"])

    def test_wrong_hosts_denied(self):
        for system, machine, cross in (("linux", "x86_64", False), ("darwin", "arm64", True), ("linux", "aarch64", True), ("win32", "ARM64", False)):
            with patch.object(target.sys, "platform", system), patch.object(target.sys, "version_info", (3, 12, 10)), patch.object(target.platform, "machine", return_value=machine):
                with self.assertRaises(RuntimeError):
                    target.install_command("lock.txt", "packages", cross_build=cross)

    def test_cross_target_is_explicit(self):
        with patch.object(target.sys, "platform", "linux"), patch.object(target.platform, "machine", return_value="x86_64"):
            command = target.install_command("lock.txt", "packages", cross_build=True)
        for flag, value in (("--platform", "win_amd64"), ("--implementation", "cp"), ("--abi", "cp312"), ("--python-version", "3.12.10")):
            self.assertEqual(command[command.index(flag) + 1], value)
        for flag in ("--require-hashes", "--no-deps", "--no-compile", "--only-binary=:all:"):
            self.assertIn(flag, command)

    @unittest.skipUnless(target.sys.platform == "linux" and target.platform.machine() == "x86_64", "native Linux pip cross-target test")
    def test_actual_pip_cross_target_hash_and_architecture(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            wheelhouse = root / "wheels"
            wheelhouse.mkdir()
            win = self.make_wheel(wheelhouse, "win_amd64")
            # A non-Windows wheel of the same package/version is also present.
            self.make_wheel(wheelhouse, "manylinux_2_17_x86_64")
            lock = root / "lock.txt"
            digest = hashlib.sha256(win.read_bytes()).hexdigest()
            lock.write_text(f"rdte-probe==1.0 --hash=sha256:{digest}\n")
            result = self.offline_pip(lock, root / "good", wheelhouse)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual((root / "good" / "rdte_probe" / "probe.pyd").read_bytes(), b"win_amd64")
            self.assertFalse(list((root / "good").rglob("*.pyc")))
            lock.write_text("rdte-probe==1.0 --hash=sha256:" + "0" * 64 + "\n")
            bad = self.offline_pip(lock, root / "bad", wheelhouse)
            self.assertNotEqual(bad.returncode, 0)
            self.assertFalse((root / "bad" / "rdte_probe" / "probe.pyd").exists())
            win.unlink()
            lock.write_text(f"rdte-probe==1.0 --hash=sha256:{digest}\n")
            wrong_arch = self.offline_pip(lock, root / "wrong-arch", wheelhouse)
            self.assertNotEqual(wrong_arch.returncode, 0)
            self.assertFalse((root / "wrong-arch" / "rdte_probe" / "probe.pyd").exists())

    @staticmethod
    def offline_pip(lock, destination, wheelhouse):
        command = target.install_command(lock, destination, cross_build=True)
        # Replace only the public index for a truly offline synthetic fixture.
        pos = command.index("--index-url")
        command[pos:pos + 2] = ["--no-index", "--find-links", str(wheelhouse)]
        return subprocess.run(command, capture_output=True, text=True, timeout=30)

    @staticmethod
    def make_wheel(root, platform_tag):
        tag = "cp312-cp312-" + platform_tag
        file = root / ("rdte_probe-1.0-" + tag + ".whl")
        info = "rdte_probe-1.0.dist-info/"
        with zipfile.ZipFile(file, "w") as wheel:
            wheel.writestr("rdte_probe/probe.pyd", platform_tag.encode())
            wheel.writestr(info + "METADATA", "Metadata-Version: 2.1\nName: rdte-probe\nVersion: 1.0\nRequires-Dist: missing-linux-only; sys_platform == 'linux'\n")
            wheel.writestr(info + "WHEEL", f"Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: {tag}\n")
            wheel.writestr(info + "RECORD", "")
        return file


if __name__ == "__main__":
    unittest.main()
