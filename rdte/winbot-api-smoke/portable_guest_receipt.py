"""Run the public WinBot offline diagnostics in an already admitted Windows guest.

Transport-neutral: the provider supplies the files and launch authority. This
program does not grant login, change execution policy, control the desktop,
create VMs, or attest its own result as an independent provider witness.
"""
import argparse
import hashlib
import json
import os
import platform
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

from payload_zip_contract import validate_payload_zip


API_MARKERS = (
    "WINBOT_API_SMOKE_PASS: native Windows health, API key and control denial",
    "WINBOT_API_SERVER_STOPPED",
)
DRAIN_MARKER = "WINBOT_JOB_DRAIN_PASS: kernel drain and owned child exit observed"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_identity(path, expected):
    if not re.fullmatch(r"[0-9a-f]{64}", expected) or sha256(path) != expected:
        raise ValueError("PAYLOAD_IDENTITY_MISMATCH")


def check_output(output, markers):
    lines = output.splitlines()
    return all(lines.count(marker) == count for marker, count in markers)


def native_windows():
    return os.name == "nt" and platform.machine().upper() in ("AMD64", "X86_64")


def check_drain_output(output):
    pattern = r"^\s*job_witness_windows_test\.go:[0-9]+: " + re.escape(DRAIN_MARKER) + r"$"
    return sum(bool(re.fullmatch(pattern, line)) for line in output.splitlines()) == 3


def run_probe(command, cwd, timeout):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True,
                            errors="replace", timeout=timeout, check=False)
    if result.returncode != 0:
        raise RuntimeError("GUEST_PROBE_FAILED")
    return result.stdout


def run(payload, payload_hash, drain, drain_hash, nonce, output):
    if not re.fullmatch(r"[0-9a-f]{64}", nonce):
        raise ValueError("INVALID_NONCE")
    if output.exists():
        raise FileExistsError("RECEIPT_ALREADY_EXISTS")
    receipt = dict(schema="winbot-portable-guest/v1", nonce=nonce,
                   payload_sha256=payload_hash, drain_sha256=drain_hash,
                   windows_guest_api_pass=False, api_process_stopped=False,
                   job_drain_pass=False, desktop_control_accepted=False,
                   provider_accepted=False, first_failure=None)
    try:
        if not native_windows():
            raise RuntimeError("NOT_WINDOWS_AMD64")
        with tempfile.TemporaryDirectory(prefix="winbot-portable-") as work:
            workdir = Path(work)
            owned_payload = workdir / "payload.zip"
            owned_drain = workdir / "drain.test.exe"
            shutil.copyfile(payload, owned_payload)
            shutil.copyfile(drain, owned_drain)
            check_identity(owned_payload, payload_hash)
            check_identity(owned_drain, drain_hash)
            root = workdir / "payload"
            root.mkdir()
            with zipfile.ZipFile(owned_payload) as source:
                validate_payload_zip(source)
                source.extractall(root)
            api = run_probe([str(root / "python" / "python.exe"), "run_smoke.py"],
                            root / "api", 120)
            if not check_output(api, [(marker, 1) for marker in API_MARKERS]):
                raise RuntimeError("API_MARKERS_MISSING")
            receipt["windows_guest_api_pass"] = True
            receipt["api_process_stopped"] = True
            observed = run_probe([str(owned_drain), "-test.run=^TestOwnedWindowsJobDrain$",
                                  "-test.v", "-test.count=3", "-test.timeout=60s"], root, 75)
            if not check_drain_output(observed):
                raise RuntimeError("DRAIN_MARKERS_MISSING")
            receipt["job_drain_pass"] = True
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError,
            zipfile.BadZipFile) as error:
        # No command, path, token or captured output is put in the receipt.
        receipt["first_failure"] = type(error).__name__
        if isinstance(error, (RuntimeError, ValueError)) and re.fullmatch(r"[A-Z0-9_]+", str(error)):
            receipt["first_failure"] = str(error)
    # Exclusive creation; interrupted writes are invalid JSON, never a PASS.
    with output.open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    return 0 if receipt["first_failure"] is None else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path)
    parser.add_argument("payload_sha256")
    parser.add_argument("drain", type=Path)
    parser.add_argument("drain_sha256")
    parser.add_argument("nonce")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    return run(args.payload.resolve(), args.payload_sha256, args.drain.resolve(),
               args.drain_sha256, args.nonce, args.output.resolve())


if __name__ == "__main__":
    raise SystemExit(main())
