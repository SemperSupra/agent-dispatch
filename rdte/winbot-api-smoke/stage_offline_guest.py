"""Stage the public WinBot smoke API and its offline Windows Python runtime."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile


PYTHON_URL = (
    "https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip"
)
PYTHON_SHA256 = "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3"
SOURCE = Path(__file__).resolve().parent


def stage(output):
    if sys.platform != "win32" or sys.version_info[:2] != (3, 12):
        raise RuntimeError("Build the offline payload with Windows Python 3.12 AMD64")
    if output.exists():
        raise FileExistsError(output)

    with tempfile.TemporaryDirectory(prefix="winbot-guest-payload-") as work:
        staging = Path(work)
        runtime = staging / "python"
        application = staging / "api"
        wheels = staging / "packages"
        archive = staging / "python.zip"
        with urllib.request.urlopen(PYTHON_URL, timeout=60) as response:
            data = response.read(12_000_000)
        if hashlib.sha256(data).hexdigest() != PYTHON_SHA256:
            raise RuntimeError("Python embeddable archive digest mismatch")
        archive.write_bytes(data)
        with zipfile.ZipFile(archive) as distribution:
            distribution.extractall(runtime)
        (runtime / "python312._pth").write_text(
            "python312.zip\n.\n..\\packages\n..\\api\n", encoding="ascii"
        )

        subprocess.run(
            [sys.executable, "-m", "pip", "--isolated", "install",
             "--index-url", "https://pypi.org/simple", "--require-hashes",
             "--only-binary=:all:", "--no-compile", "--target", str(wheels),
             "-r", str(SOURCE / "smoke-requirements.txt")],
            check=True,
        )
        application.mkdir()
        for filename in ("main.py", "capabilities.py", "run_smoke.py"):
            shutil.copy2(SOURCE / filename, application / filename)
        for folder in ("core", "endpoints", "static"):
            shutil.copytree(
                SOURCE / folder, application / folder,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
            )

        with zipfile.ZipFile(output, "x", zipfile.ZIP_DEFLATED) as payload:
            for top in (runtime, application, wheels):
                for member in sorted(top.rglob("*")):
                    if member.is_file():
                        payload.write(member, member.relative_to(staging))
    with output.open("rb") as stream:
        print(f"WINBOT_OFFLINE_PAYLOAD_SHA256={hashlib.file_digest(stream, 'sha256').hexdigest()}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    stage(parser.parse_args().output.resolve())
