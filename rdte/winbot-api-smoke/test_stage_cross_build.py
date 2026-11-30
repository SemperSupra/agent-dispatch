import hashlib
import io
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import stage_offline_guest as stage
import test_windows_target_wheels as wheel_tests


@unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64", "Linux x64 cross-build test")
class StageCrossBuild(unittest.TestCase):
    def test_real_offline_wheel_stage_with_synthetic_embed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            source.mkdir()
            for name in ("main.py", "capabilities.py", "run_smoke.py"):
                (source / name).write_text("# synthetic fixture\n")
            for name in ("core", "endpoints", "static"):
                (source / name).mkdir()
                (source / name / "fixture.txt").write_text(name)
            wheelhouse = root / "wheels"
            wheelhouse.mkdir()
            wheel = wheel_tests.WindowsTargetWheels.make_wheel(wheelhouse, "win_amd64")
            digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
            (source / "smoke-requirements.txt").write_text(f"rdte-probe==1.0 --hash=sha256:{digest}\n")
            archive = io.BytesIO()
            with zipfile.ZipFile(archive, "w") as embed:
                embed.writestr("python.exe", b"NOT AN EXECUTABLE")
                embed.writestr("python312.zip", b"synthetic")
            embed_data = archive.getvalue()
            real_run = subprocess.run

            def offline_run(command, **kwargs):
                command = list(command)
                index = command.index("--index-url")
                command[index:index + 2] = ["--no-index", "--find-links", str(wheelhouse)]
                return real_run(command, capture_output=True, timeout=30, **kwargs)

            payload = root / "payload.zip"
            with patch.object(stage, "SOURCE", source), patch.object(stage, "PYTHON_SHA256", hashlib.sha256(embed_data).hexdigest()), patch.object(stage.urllib.request, "urlopen", return_value=io.BytesIO(embed_data)), patch.object(stage.subprocess, "run", side_effect=offline_run):
                stage.stage(payload, cross_build=True)
            with zipfile.ZipFile(payload) as result:
                self.assertEqual(result.read("python/python.exe"), b"NOT AN EXECUTABLE")
                self.assertEqual(result.read("packages/rdte_probe/probe.pyd"), b"win_amd64")
                self.assertEqual(result.read("api/main.py"), b"# synthetic fixture\n")
                self.assertIn(b"..\\packages", result.read("python/python312._pth"))
                self.assertFalse(any(name.endswith(".pyc") for name in result.namelist()))

    def test_wrong_platform_rejected_before_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(stage.urllib.request, "urlopen") as network:
                with self.assertRaises(RuntimeError):
                    stage.stage(Path(tmp) / "payload.zip")
                network.assert_not_called()


if __name__ == "__main__":
    unittest.main()
