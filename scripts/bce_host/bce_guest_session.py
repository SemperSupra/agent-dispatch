"""Non-authorizing QEMU/systemd-run session command builder for BCE guest qualification."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bce_host as host
import placement

DEFAULT_EXECUTABLE = "/usr/bin/qemu-system-x86_64"
DEFAULT_HTTP_PORT = 18080
DEFAULT_HTTPS_PORT = 18443
DEFAULT_MEMORY_MIB = 8192
DEFAULT_CPUS = 2
DEFAULT_RUNTIME_MAX_SEC = 3300
QMP_SOCKET_NAME = "qmp.sock"
PIDFILE_NAME = "qemu.pid"


def sha256_file(path):
    """Return lowercase SHA-256 hex digest for a file."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_session_dir(session_dir):
    """Validate that session_dir is a 0700 directory owned by current UID and not a symlink."""
    host.check(session_dir is not None, "missing_session_dir")
    path = Path(session_dir)
    info = path.lstat()
    host.check(not stat.S_ISLNK(info.st_mode), "session_dir_symlink")
    host.check(stat.S_ISDIR(info.st_mode), "session_dir_not_dir")
    host.check(stat.S_IMODE(info.st_mode) == 0o700, "session_dir_permissions")
    host.check(info.st_uid == os.geteuid(), "session_dir_owner")
    return path


def validate_image_path(image_path, expected_sha256=None):
    """Validate that image_path is a non-empty regular file matching expected_sha256."""
    host.check(image_path is not None, "missing_image_path")
    path = Path(image_path)
    info = path.lstat()
    host.check(not stat.S_ISLNK(info.st_mode), "image_path_symlink")
    host.check(stat.S_ISREG(info.st_mode), "invalid_image_path")
    host.check(info.st_size > 0, "empty_image_path")
    digest = sha256_file(path)
    if expected_sha256 is not None:
        host.check(
            isinstance(expected_sha256, str)
            and len(expected_sha256) == 64
            and all(ch in "0123456789abcdefABCDEF" for ch in expected_sha256),
            "invalid_expected_sha256",
        )
        host.check(digest == expected_sha256.lower(), "image_sha256_mismatch")
    return {"path": path, "size_bytes": info.st_size, "sha256": digest}


def resolve_stock_executable(stock_module):
    """Resolve and validate the admitted stock QEMU profile from truenas_outer_qemu_profile."""
    selection = stock_module.resolve("stock")
    host.check(isinstance(selection, dict), "invalid_stock_profile")
    host.check(selection.get("profile") == "stock", "unexpected_stock_profile")
    host.check(selection.get("runtime_profile_admitted") is True, "stock_profile_unadmitted")
    host.check(selection.get("accelerator_requested") == "kvm", "stock_accelerator_mismatch")
    executable = selection.get("executable")
    host.check(isinstance(executable, str) and bool(executable.strip()), "invalid_stock_executable")
    return selection


def qemu_command(
    image_path,
    session_dir,
    *,
    http=DEFAULT_HTTP_PORT,
    https=DEFAULT_HTTPS_PORT,
    executable=DEFAULT_EXECUTABLE,
    memory_mib=DEFAULT_MEMORY_MIB,
    cpus=DEFAULT_CPUS,
    expected_sha256=None,
):
    """Build the non-authorizing QEMU argv list for a private session directory."""
    session = validate_session_dir(session_dir)
    image_info = validate_image_path(image_path, expected_sha256=expected_sha256)
    image = image_info["path"]
    host.check(
        isinstance(executable, str) and bool(executable.strip()) and Path(executable).is_absolute(),
        "invalid_executable",
    )
    host.check(type(memory_mib) is int and memory_mib > 0, "invalid_memory_mib")
    host.check(type(cpus) is int and cpus > 0, "invalid_cpus")
    host.check("," not in str(image) and "," not in str(session), "invalid_path_character")
    netdev_arg = host.netdev(http, https)
    qmp_sock = session / QMP_SOCKET_NAME
    pidfile = session / PIDFILE_NAME
    return [
        executable,
        "-machine",
        "q35,accel=kvm",
        "-m",
        str(memory_mib),
        "-smp",
        str(cpus),
        "-nographic",
        "-netdev",
        netdev_arg,
        "-device",
        "virtio-net-pci,netdev=net0",
        "-qmp",
        f"unix:{qmp_sock},server=on,wait=off",
        "-pidfile",
        str(pidfile),
        "-drive",
        f"file={image},if=virtio,format=raw,snapshot=on",
    ]


def build_session_unit_command(
    unit_name,
    image_path,
    session_dir,
    *,
    runtime_max_sec=DEFAULT_RUNTIME_MAX_SEC,
    http=DEFAULT_HTTP_PORT,
    https=DEFAULT_HTTPS_PORT,
    executable=None,
    stock_module=None,
    expected_sha256=None,
    memory_mib=DEFAULT_MEMORY_MIB,
    cpus=DEFAULT_CPUS,
):
    """Build the systemd-run unit argv wrapping qemu_command via placement.service_args."""
    host.check(
        isinstance(unit_name, str)
        and bool(unit_name.strip())
        and "/" not in unit_name
        and "\0" not in unit_name,
        "invalid_unit_name",
    )
    resolved_executable = executable
    if stock_module is not None:
        selection = resolve_stock_executable(stock_module)
        if resolved_executable is None:
            resolved_executable = selection["executable"]
        else:
            host.check(resolved_executable == selection["executable"], "executable_profile_mismatch")
    if resolved_executable is None:
        resolved_executable = DEFAULT_EXECUTABLE
    cmd = qemu_command(
        image_path,
        session_dir,
        http=http,
        https=https,
        executable=resolved_executable,
        memory_mib=memory_mib,
        cpus=cpus,
        expected_sha256=expected_sha256,
    )
    return placement.service_args(unit_name, runtime_max_sec=runtime_max_sec, command=cmd)


def plan_session(
    unit_name,
    image_path,
    session_dir,
    *,
    runtime_max_sec=DEFAULT_RUNTIME_MAX_SEC,
    http=DEFAULT_HTTP_PORT,
    https=DEFAULT_HTTPS_PORT,
    executable=None,
    stock_module=None,
    expected_sha256=None,
    memory_mib=DEFAULT_MEMORY_MIB,
    cpus=DEFAULT_CPUS,
):
    """Return a non-authorizing session command plan without launching a VM."""
    session = validate_session_dir(session_dir)
    image_info = validate_image_path(image_path, expected_sha256=expected_sha256)
    stock_selection = resolve_stock_executable(stock_module) if stock_module is not None else None
    resolved_executable = executable
    if stock_selection is not None:
        if resolved_executable is None:
            resolved_executable = stock_selection["executable"]
        else:
            host.check(resolved_executable == stock_selection["executable"], "executable_profile_mismatch")
    if resolved_executable is None:
        resolved_executable = DEFAULT_EXECUTABLE
    qemu_cmd = qemu_command(
        image_info["path"],
        session,
        http=http,
        https=https,
        executable=resolved_executable,
        memory_mib=memory_mib,
        cpus=cpus,
        expected_sha256=image_info["sha256"],
    )
    unit_cmd = build_session_unit_command(
        unit_name,
        image_info["path"],
        session,
        runtime_max_sec=runtime_max_sec,
        http=http,
        https=https,
        executable=resolved_executable,
        stock_module=stock_module,
        expected_sha256=image_info["sha256"],
        memory_mib=memory_mib,
        cpus=cpus,
    )
    plan = {
        "launch_authorized": False,
        "guest_started": False,
        "status": "HOLD",
        "unit_name": unit_name,
        "session_dir": str(session),
        "qmp_socket": str(session / QMP_SOCKET_NAME),
        "pidfile": str(session / PIDFILE_NAME),
        "image_path": str(image_info["path"]),
        "image_sha256": image_info["sha256"],
        "netdev": host.netdev(http, https),
        "qemu_command": qemu_cmd,
        "unit_command": unit_cmd,
    }
    if stock_selection is not None:
        plan["stock_profile"] = stock_selection
    return plan


def _load_stock_module(path):
    resolved = Path(path).resolve(strict=True)
    host.check(resolved.is_file(), "missing_stock_module")
    spec = importlib.util.spec_from_file_location("truenas_outer_qemu_profile", resolved)
    host.check(spec is not None and spec.loader is not None, "invalid_stock_module")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv=None):
    """CLI entrypoint that outputs a non-authorizing session plan and never launches a VM."""
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--unit-name", required=True)
    parser.add_argument("--image-path", type=Path, required=True)
    parser.add_argument("--session-dir", type=Path, required=True)
    parser.add_argument("--expected-sha256", default=None)
    parser.add_argument("--http-port", type=int, default=DEFAULT_HTTP_PORT)
    parser.add_argument("--https-port", type=int, default=DEFAULT_HTTPS_PORT)
    parser.add_argument("--memory-mib", type=int, default=DEFAULT_MEMORY_MIB)
    parser.add_argument("--cpus", type=int, default=DEFAULT_CPUS)
    parser.add_argument("--runtime-max-sec", type=int, default=DEFAULT_RUNTIME_MAX_SEC)
    parser.add_argument("--executable", default=None)
    parser.add_argument("--stock-module", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        stock_module = _load_stock_module(args.stock_module) if args.stock_module is not None else None
        report = plan_session(
            args.unit_name,
            args.image_path,
            args.session_dir,
            runtime_max_sec=args.runtime_max_sec,
            http=args.http_port,
            https=args.https_port,
            executable=args.executable,
            stock_module=stock_module,
            expected_sha256=args.expected_sha256,
            memory_mib=args.memory_mib,
            cpus=args.cpus,
        )
        print(json.dumps(report, sort_keys=True))
        return 0
    except (ValueError, KeyError, OSError, RuntimeError) as exc:
        report = {
            "launch_authorized": False,
            "guest_started": False,
            "status": "HOLD",
            "failure": type(exc).__name__,
        }
        if str(exc).isascii() and str(exc):
            report["reason"] = str(exc)[:64]
        print(json.dumps(report, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
