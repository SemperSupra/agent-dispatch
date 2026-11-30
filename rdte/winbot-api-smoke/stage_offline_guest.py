"""Stage the public WinBot smoke API and its offline Windows Python runtime."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile

from windows_target_wheels import install_command


PYTHON_URL = (
    "https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip"
)
PYTHON_SHA256 = "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3"
SOURCE = Path(__file__).resolve().parent


def stage(output, *, cross_build=False):
    if output.exists():
        raise FileExistsError(output)

    with tempfile.TemporaryDirectory(prefix="winbot-guest-payload-") as work:
        staging = Path(work)
        runtime = staging / "python"
        application = staging / "api"
        wheels = staging / "packages"
        archive = staging / "python.zip"
        command = install_command(SOURCE / "smoke-requirements.txt", wheels,
                                  cross_build=cross_build)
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

        subprocess.run(command, check=True)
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
    parser.add_argument("--cross-build", action="store_true",
                        help="Stage Windows AMD64 dependencies on Linux x64; guest validation still required")
    args = parser.parse_args()
    stage(args.output.resolve(), cross_build=args.cross_build)
