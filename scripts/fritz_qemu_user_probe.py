#!/usr/bin/env python3
"""Public-safe FRITZ!OS E0/E1 probe: exact artifact -> SquashFS -> ELF ABI -> qemu-user.

The probe intentionally publishes metadata only. It never emits firmware/rootfs payloads.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile
import urllib.parse
from collections import Counter
from typing import Iterable

SCHEMA_VERSION = 1
EXPERIMENT = "fritz-qemu-user-e0-e1/v1"
SQUASHFS_MAGICS = (b"hsqs", b"sqsh")
MIPS_MACHINE = 8


def _run(argv: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_tar_members(path: pathlib.Path) -> list[str]:
    names: list[str] = []
    with tarfile.open(path, "r:*") as tf:
        for member in tf.getmembers():
            p = pathlib.PurePosixPath(member.name)
            if p.is_absolute() or ".." in p.parts:
                raise ValueError(f"unsafe tar member path: {member.name!r}")
            if member.issym() or member.islnk():
                target = pathlib.PurePosixPath(member.linkname)
                if target.is_absolute() or ".." in target.parts:
                    raise ValueError(
                        f"unsafe tar link target: {member.name!r} -> {member.linkname!r}"
                    )
            names.append(member.name)
    return names


class FirmwareHTTPNotFound(RuntimeError):
    pass


class FirmwareHTTPFailure(RuntimeError):
    pass


class FirmwareTransportFailure(RuntimeError):
    pass


class FirmwareSizeMismatch(RuntimeError):
    pass


class FirmwareDigestMismatch(RuntimeError):
    pass


class FirmwareInputUnavailable(RuntimeError):
    pass


class FirmwareInputRejected(RuntimeError):
    pass


def validate_firmware_pin(expected_size: int, expected_sha256: str) -> None:
    if (type(expected_size) is not int or expected_size <= 0
            or not isinstance(expected_sha256, str)
            or not re.fullmatch(r"[a-fA-F0-9]{64}", expected_sha256)):
        raise FirmwareInputRejected("invalid exact firmware pin")


def verify_exact_file(path: pathlib.Path, *, expected_size: int, expected_sha256: str) -> dict:
    validate_firmware_pin(expected_size, expected_sha256)
    try:
        if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
            raise FirmwareInputRejected("firmware input is not a regular file")
        size = path.stat().st_size
        if size != expected_size:
            raise FirmwareSizeMismatch("firmware size mismatch")
        digest = sha256_file(path)
    except OSError:
        raise FirmwareInputUnavailable("firmware input unavailable") from None
    if digest.lower() != expected_sha256.lower():
        raise FirmwareDigestMismatch("firmware digest mismatch")
    return {"bytes": size, "sha256": digest}


def acquire_exact(
    destination: pathlib.Path, *, expected_size: int, expected_sha256: str,
    url: str | None = None, local_file: pathlib.Path | None = None,
) -> dict:
    """Materialize an explicitly selected source; never auto-fallback.

    Stage privately, verify before publication into the disposable work area,
    never modify the source, and never serialize a source path/URL or error body.
    Source custody/authenticity is a separate decision from byte identity.
    """
    validate_firmware_pin(expected_size, expected_sha256)
    if (url is None) == (local_file is None):
        raise FirmwareInputRejected("select exactly one firmware input")
    if local_file is not None:
        local_file = pathlib.Path(local_file)
        try:
            if local_file.is_symlink() or local_file.resolve() == destination.resolve():
                raise FirmwareInputRejected("firmware input is not an independent regular file")
        except OSError:
            raise FirmwareInputUnavailable("firmware input unavailable") from None
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".firmware-stage-", dir=destination.parent) as td:
            staged = pathlib.Path(td) / "firmware.image"
            if local_file is not None:
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
                try:
                    fd = os.open(local_file, flags)
                    with os.fdopen(fd, "rb") as src:
                        info = os.fstat(src.fileno())
                        if not stat.S_ISREG(info.st_mode):
                            raise FirmwareInputRejected("firmware input is not a regular file")
                        if info.st_size != expected_size:
                            raise FirmwareSizeMismatch("firmware size mismatch")
                        remaining = expected_size
                        with staged.open("xb") as dst:
                            while remaining:
                                chunk = src.read(min(1024 * 1024, remaining))
                                if not chunk:
                                    raise FirmwareSizeMismatch("firmware size mismatch")
                                dst.write(chunk)
                                remaining -= len(chunk)
                            if src.read(1):
                                raise FirmwareSizeMismatch("firmware size mismatch")
                except FileNotFoundError:
                    raise FirmwareInputUnavailable("firmware input unavailable") from None
                except OSError:
                    raise FirmwareInputUnavailable("firmware input unavailable") from None
            else:
                try:
                    parsed = urllib.parse.urlsplit(url)
                    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment or parsed.query:
                        raise FirmwareInputRejected("firmware URL must be a credential-free HTTPS URL")
                except ValueError:
                    raise FirmwareInputRejected("invalid firmware URL") from None
                curl = shutil.which("curl")
                if not curl:
                    raise FirmwareTransportFailure("firmware transfer tool unavailable")
                try:
                    cp = _run([
                        curl, "--fail", "--location", "--max-redirs", "5",
                        "--proto", "=https", "--proto-redir", "=https",
                        "--retry", "2", "--connect-timeout", "15", "--max-time", "120",
                        "--max-filesize", str(expected_size), "--silent", "--show-error",
                        "--write-out", "%{http_code}", "--output", str(staged),
                        "--url", url,
                    ], timeout=180)
                except (OSError, subprocess.TimeoutExpired):
                    raise FirmwareTransportFailure("firmware transfer failed") from None
                status = (cp.stdout or "").strip()
                if status == "404":
                    raise FirmwareHTTPNotFound("firmware upstream HTTP not found")
                if re.fullmatch(r"[45][0-9]{2}", status):
                    raise FirmwareHTTPFailure("firmware upstream HTTP failure")
                if cp.returncode == 63:
                    raise FirmwareSizeMismatch("firmware transfer exceeded size pin")
                if cp.returncode != 0:
                    raise FirmwareTransportFailure("firmware transfer failed")
                if status != "200":
                    raise FirmwareHTTPFailure("firmware unexpected HTTP status")
            exact = verify_exact_file(staged, expected_size=expected_size, expected_sha256=expected_sha256)
            staged.chmod(0o600)
            os.replace(staged, destination)
            return exact
    except OSError:
        raise FirmwareInputUnavailable("firmware input or staging unavailable") from None


def download_exact(
    url: str, destination: pathlib.Path, *, expected_size: int, expected_sha256: str,
) -> dict:
    return acquire_exact(destination, url=url, expected_size=expected_size, expected_sha256=expected_sha256)


def extract_outer(firmware: pathlib.Path, payload: pathlib.Path) -> list[str]:
    tar = shutil.which("tar")
    if not tar:
        raise RuntimeError("tar not installed")
    names = _safe_tar_members(firmware)
    payload.mkdir(parents=True, exist_ok=True)
    cp = _run(
        [
            tar,
            "--no-same-owner",
            "--no-same-permissions",
            "-xf",
            str(firmware),
            "-C",
            str(payload),
        ],
        timeout=120,
    )
    if cp.returncode != 0:
        raise RuntimeError(
            f"outer firmware extraction failed with tar exit {cp.returncode}"
        )
    return names


def regular_files(root: pathlib.Path) -> Iterable[pathlib.Path]:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [
            d for d in dirnames if not pathlib.Path(dirpath, d).is_symlink()
        ]
        for name in filenames:
            p = pathlib.Path(dirpath, name)
            try:
                mode = p.lstat().st_mode
            except OSError:
                continue
            if stat.S_ISREG(mode):
                yield p


def find_squashfs_offsets(payload: pathlib.Path) -> list[tuple[pathlib.Path, int]]:
    offsets: list[tuple[pathlib.Path, int]] = []
    for path in regular_files(payload):
        try:
            data = path.read_bytes()
        except OSError:
            continue
        for magic in SQUASHFS_MAGICS:
            start = 0
            while True:
                off = data.find(magic, start)
                if off < 0:
                    break
                offsets.append((path, off))
                start = off + len(magic)
    seen = set()
    unique: list[tuple[pathlib.Path, int]] = []
    for item in sorted(offsets, key=lambda x: (str(x[0]), x[1])):
        key = (str(item[0]), item[1])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def extract_squashfs_roots(
    payload: pathlib.Path,
    roots_dir: pathlib.Path,
    scratch: pathlib.Path,
) -> list[pathlib.Path]:
    unsquashfs = shutil.which("unsquashfs")
    if not unsquashfs:
        raise RuntimeError("unsquashfs not installed")
    roots_dir.mkdir(parents=True, exist_ok=True)
    scratch.mkdir(parents=True, exist_ok=True)
    extracted: list[pathlib.Path] = []
    for index, (source, offset) in enumerate(
        find_squashfs_offsets(payload), start=1
    ):
        carved = scratch / f"squashfs-{index}.img"
        with source.open("rb") as src, carved.open("wb") as dst:
            src.seek(offset)
            shutil.copyfileobj(src, dst, 1024 * 1024)
        dest = roots_dir / f"root-{index}"
        cp = _run(
            [unsquashfs, "-no-xattrs", "-d", str(dest), str(carved)],
            timeout=180,
        )
        try:
            carved.unlink()
        except OSError:
            pass
        if cp.returncode == 0 and dest.exists():
            extracted.append(dest)
        else:
            shutil.rmtree(dest, ignore_errors=True)
    return extracted


def parse_elf_header(path: pathlib.Path) -> dict | None:
    try:
        with path.open("rb") as f:
            data = f.read(20)
    except OSError:
        return None
    if len(data) < 20 or data[:4] != b"\x7fELF":
        return None
    elf_class = data[4]
    data_encoding = data[5]
    if data_encoding == 1:
        endian = "little"
        fmt = "<H"
    elif data_encoding == 2:
        endian = "big"
        fmt = ">H"
    else:
        return None
    machine = struct.unpack(fmt, data[18:20])[0]
    return {
        "class": {1: "ELF32", 2: "ELF64"}.get(
            elf_class, f"class-{elf_class}"
        ),
        "endian": endian,
        "machine": machine,
        "machineName": "MIPS" if machine == MIPS_MACHINE else f"EM_{machine}",
    }


def root_file_count(root: pathlib.Path) -> int:
    return sum(1 for _ in regular_files(root))


def select_root(roots: list[pathlib.Path]) -> pathlib.Path:
    if not roots:
        raise RuntimeError("no SquashFS roots extracted")
    return max(roots, key=lambda p: (root_file_count(p), str(p)))


def inventory_elf(root: pathlib.Path) -> dict:
    counts: Counter[tuple[str, str, int]] = Counter()
    mips_paths: list[str] = []
    elf_count = 0
    mips_count = 0
    for path in regular_files(root):
        header = parse_elf_header(path)
        if not header:
            continue
        elf_count += 1
        counts[
            (header["class"], header["endian"], header["machine"])
        ] += 1
        if header["machine"] == MIPS_MACHINE:
            mips_count += 1
            if len(mips_paths) < 20:
                mips_paths.append(
                    "/" + str(path.relative_to(root)).replace(os.sep, "/")
                )
    variants = [
        {
            "class": cls,
            "endian": endian,
            "machine": machine,
            "machineName": (
                "MIPS" if machine == MIPS_MACHINE else f"EM_{machine}"
            ),
            "count": count,
        }
        for (cls, endian, machine), count in sorted(counts.items())
    ]
    return {
        "elfCount": elf_count,
        "mipsElfCount": mips_count,
        "variants": variants,
        "mipsPathSamples": sorted(mips_paths),
    }


def qemu_for_header(header: dict) -> str:
    if header.get("machine") != MIPS_MACHINE:
        raise ValueError("candidate is not MIPS")
    endian = header.get("endian")
    if endian == "big":
        return "qemu-mips-static"
    if endian == "little":
        return "qemu-mipsel-static"
    raise ValueError(f"unsupported MIPS endian: {endian!r}")


def select_harmless_candidate(
    root: pathlib.Path,
) -> tuple[pathlib.Path, list[str], dict]:
    candidates = [
        ("bin/true", []),
        ("usr/bin/true", []),
        ("bin/busybox", ["true"]),
        ("usr/bin/busybox", ["true"]),
    ]
    for rel, args in candidates:
        path = root / rel
        try:
            mode = path.lstat().st_mode
        except OSError:
            continue
        if not stat.S_ISREG(mode):
            continue
        header = parse_elf_header(path)
        if header and header["machine"] == MIPS_MACHINE:
            return path, args, header
    raise RuntimeError(
        "no bounded harmless MIPS candidate found (/bin/true or BusyBox)"
    )


def dynamic_interpreter(path: pathlib.Path) -> str | None:
    readelf = shutil.which("readelf")
    if not readelf:
        return None
    cp = _run([readelf, "-l", str(path)], timeout=20)
    if cp.returncode != 0:
        return None
    match = re.search(
        r"Requesting program interpreter:\s*([^\]]+)\]",
        cp.stdout,
    )
    return match.group(1).strip() if match else None



def guest_path_state(root: pathlib.Path, guest_path: str) -> dict:
    rel = guest_path.lstrip("/")
    path = root / rel
    try:
        mode = path.lstat().st_mode
    except OSError:
        return {"path": guest_path, "exists": False}
    if stat.S_ISLNK(mode):
        target = os.readlink(path)
        guest_target = (
            root / target.lstrip("/")
            if target.startswith("/")
            else path.parent / target
        )
        return {
            "path": guest_path,
            "exists": True,
            "kind": "symlink",
            "target": target,
            "guestTargetExists": guest_target.exists(),
        }
    return {
        "path": guest_path,
        "exists": True,
        "kind": "regular" if stat.S_ISREG(mode) else "other",
    }


def normalize_guest_absolute_symlinks(root: pathlib.Path) -> dict:
    rewritten: list[dict] = []
    rewritten_count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        names = list(dirnames) + list(filenames)
        for name in names:
            path = pathlib.Path(dirpath, name)
            try:
                if not path.is_symlink():
                    continue
                target = os.readlink(path)
            except OSError:
                continue
            if not target.startswith("/"):
                continue
            guest_target = root / target.lstrip("/")
            if not guest_target.exists() and not guest_target.is_symlink():
                continue
            relative_target = os.path.relpath(
                guest_target, start=path.parent
            )
            path.unlink()
            path.symlink_to(relative_target)
            rewritten_count += 1
            if len(rewritten) < 20:
                rewritten.append(
                    {
                        "path": (
                            "/"
                            + str(path.relative_to(root)).replace(
                                os.sep, "/"
                            )
                        ),
                        "target": target,
                        "hostSafeTarget": relative_target.replace(
                            os.sep, "/"
                        ),
                    }
                )
    return {
        "rewrittenCount": rewritten_count,
        "samples": rewritten,
    }


def classify_qemu_stderr(stderr: str) -> str | None:
    if not stderr:
        return None
    if (
        "uncaught target signal 4" in stderr
        or "Illegal instruction" in stderr
    ):
        return "SIGILL"
    if (
        "Could not open" in stderr
        and "No such file or directory" in stderr
    ):
        return "MISSING_GUEST_PATH"
    if "Invalid ELF image" in stderr:
        return "INVALID_ELF"
    return "OTHER"


def qemu_cpu_models(qemu: str) -> list[str]:
    cp = _run([qemu, "-cpu", "help"], timeout=20)
    text = (cp.stdout or "") + "\n" + (cp.stderr or "")
    models: list[str] = []
    for line in text.splitlines():
        match = re.search(r"'([^']+)'", line)
        if match:
            models.append(match.group(1))
            continue
        parts = line.strip().split()
        if (
            len(parts) >= 2
            and parts[0].lower().startswith("mips")
        ):
            models.append(parts[-1])
    seen: set[str] = set()
    return [
        model
        for model in models
        if not (model in seen or seen.add(model))
    ]


def readelf_flags(path: pathlib.Path) -> str | None:
    readelf = shutil.which("readelf")
    if not readelf:
        return None
    cp = _run([readelf, "-h", str(path)], timeout=20)
    if cp.returncode != 0:
        return None
    for line in cp.stdout.splitlines():
        if line.strip().startswith("Flags:"):
            return line.split(":", 1)[1].strip()
    return None

def execute_candidate(
    root: pathlib.Path,
    candidate: pathlib.Path,
    candidate_args: list[str],
    header: dict,
) -> dict:
    qemu_name = qemu_for_header(header)
    qemu = shutil.which(qemu_name)
    if not qemu:
        raise RuntimeError(
            f"required emulator not installed: {qemu_name}"
        )

    def invoke(cpu: str | None) -> dict:
        argv = [qemu]
        if cpu:
            argv += ["-cpu", cpu]
        argv += [
            "-L",
            str(root),
            str(candidate),
            *candidate_args,
        ]
        cp = _run(argv, timeout=30)
        return {
            "cpuModel": cpu or "default",
            "exitCode": cp.returncode,
            "stdoutBytes": len(
                cp.stdout.encode("utf-8", errors="replace")
            ),
            "stderrBytes": len(
                cp.stderr.encode("utf-8", errors="replace")
            ),
            "stderrClass": classify_qemu_stderr(cp.stderr),
            "oracleSatisfied": cp.returncode == 0,
        }

    attempts = [invoke(None)]
    if (
        not attempts[0]["oracleSatisfied"]
        and attempts[0]["stderrClass"] == "SIGILL"
    ):
        for cpu in qemu_cpu_models(qemu):
            result = invoke(cpu)
            attempts.append(result)
            if result["oracleSatisfied"]:
                break

    winner = next(
        (
            attempt
            for attempt in attempts
            if attempt["oracleSatisfied"]
        ),
        attempts[0],
    )
    return {
        "candidate": (
            "/"
            + str(candidate.relative_to(root)).replace(
                os.sep, "/"
            )
        ),
        "candidateArgs": candidate_args,
        "candidateAbi": header,
        "readelfFlags": readelf_flags(candidate),
        "dynamicInterpreter": dynamic_interpreter(candidate),
        "qemu": qemu_name,
        "selectedCpuModel": (
            winner["cpuModel"]
            if winner["oracleSatisfied"]
            else None
        ),
        "attempts": attempts,
        "exitCode": winner["exitCode"],
        "stdoutBytes": winner["stdoutBytes"],
        "stderrBytes": winner["stderrBytes"],
        "stderrClass": winner["stderrClass"],
        "oracleSatisfied": winner["oracleSatisfied"],
    }


def run_probe(args: argparse.Namespace) -> dict:
    work = pathlib.Path(args.work_dir).resolve()
    firmware = work / "original" / "firmware.image"
    payload = work / "payload"
    roots_dir = work / "roots"
    scratch = work / "scratch"
    for p in (firmware.parent, payload, roots_dir, scratch):
        p.mkdir(parents=True, exist_ok=True)

    exact = acquire_exact(
        firmware, url=args.firmware_url, local_file=args.firmware_file,
        expected_size=args.expected_size,
        expected_sha256=args.expected_sha256,
    )
    outer_members = extract_outer(firmware, payload)
    roots = extract_squashfs_roots(payload, roots_dir, scratch)
    selected = select_root(roots)
    elf = inventory_elf(selected)
    if elf["mipsElfCount"] < 1:
        raise RuntimeError(
            "E0 failed: extracted root contains no observed MIPS ELF"
        )
    candidate, candidate_args, header = select_harmless_candidate(selected)
    interpreter = dynamic_interpreter(candidate)
    interpreter_before = (
        guest_path_state(selected, interpreter)
        if interpreter
        else None
    )
    symlink_translation = normalize_guest_absolute_symlinks(selected)
    interpreter_after = (
        guest_path_state(selected, interpreter)
        if interpreter
        else None
    )
    execution = execute_candidate(
        selected,
        candidate,
        candidate_args,
        header,
    )
    execution["interpreterBeforeHostTranslation"] = interpreter_before
    execution["interpreterAfterHostTranslation"] = interpreter_after
    execution["guestSymlinkTranslation"] = symlink_translation

    return {
        "schemaVersion": SCHEMA_VERSION,
        "experiment": EXPERIMENT,
        "classification": (
            "SUPPORTED"
            if execution["oracleSatisfied"]
            else "ORACLE_FAILURE"
        ),
        "oracleSatisfied": bool(execution["oracleSatisfied"]),
        "target": {
            "kind": "explicit-local-file" if args.firmware_file else "public-runtime-download",
            "expectedBytes": args.expected_size,
            "expectedSha256": args.expected_sha256.lower(),
            "observedBytes": exact["bytes"],
            "observedSha256": exact["sha256"],
        },
        "e0": {
            "outerMemberCount": len(outer_members),
            "squashfsRootCount": len(roots),
            "selectedRootRegularFileCount": root_file_count(selected),
            "elf": elf,
            "oracleSatisfied": (
                len(roots) >= 1 and elf["mipsElfCount"] >= 1
            ),
        },
        "e1": execution,
        "safety": {
            "rawFirmwarePublished": False,
            "rootfsPublished": False,
            "binaryPayloadPublished": False,
            "networkTarget": "artifact-download-only",
            "physicalRouterContact": False,
            "routerMutationAuthorized": False,
        },
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser()
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--firmware-url")
    source.add_argument("--firmware-file", type=pathlib.Path)
    p.add_argument("--expected-size", required=True, type=int)
    p.add_argument("--expected-sha256", required=True)
    p.add_argument("--work-dir", required=True)
    p.add_argument("--receipt", required=True)
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    receipt_path = pathlib.Path(args.receipt)
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        receipt = run_probe(args)
        rc = 0 if receipt.get("oracleSatisfied") else 2
    except Exception as exc:
        receipt = {
            "schemaVersion": SCHEMA_VERSION,
            "experiment": EXPERIMENT,
            "classification": "HARNESS_FAILURE",
            "oracleSatisfied": False,
            "error": {
                "type": type(exc).__name__,
                "message": str(exc)[:1000],
            },
            "safety": {
                "rawFirmwarePublished": False,
                "rootfsPublished": False,
                "binaryPayloadPublished": False,
                "physicalRouterContact": False,
                "routerMutationAuthorized": False,
            },
        }
        rc = 3
    receipt_path.write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "classification": receipt["classification"],
                "oracleSatisfied": receipt["oracleSatisfied"],
            },
            sort_keys=True,
        )
    )
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
