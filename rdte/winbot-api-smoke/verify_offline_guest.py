"""Exercise the packaged guest payload without installing any dependencies."""
import hashlib
from pathlib import Path
import subprocess
import tempfile
import zipfile


def run(payload, expected_digest):
    with payload.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected_digest:
            raise RuntimeError("Offline payload digest mismatch")
    with tempfile.TemporaryDirectory(prefix="winbot-offline-smoke-") as root:
        target = Path(root)
        with zipfile.ZipFile(payload) as source:
            source.extractall(target)
        subprocess.run(
            [str(target / "python" / "python.exe"), "run_smoke.py"],
            cwd=target / "api",
            check=True,
        )
    print("WINBOT_OFFLINE_PAYLOAD_SMOKE_PASS")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("payload", type=Path)
    parser.add_argument("sha256")
    options = parser.parse_args()
    run(options.payload, options.sha256)
