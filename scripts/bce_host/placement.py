"""One fixed host-only placement check. Does not boot a guest or reserve a slot."""
import fcntl
import grp
import stat
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bce_host as host


def unit():
    run = os.environ["GITHUB_RUN_ID"]
    attempt = os.environ["GITHUB_RUN_ATTEMPT"]
    host.check(re.fullmatch("[1-9][0-9]{0,19}", run) and attempt == "1", "run_identity")
    return "bce-" + run + "-" + attempt + ".service"


def service_args(name, *, runtime_max_sec=60, command=None):
    host.check(type(runtime_max_sec) is int and runtime_max_sec > 0,
               "invalid_runtime_max_sec")
    if command is not None:
        host.check(not isinstance(command, (str, bytes)), "invalid_command")
        cmd = list(command)
        host.check(len(cmd) > 0 and all(isinstance(part, str) and bool(part) for part in cmd),
                   "invalid_command")
    else:
        cmd = ["/usr/bin/python3", "-IB", str(Path(__file__).resolve()), "--child", name]
    args = ["sudo", "-n", "systemd-run", "--quiet", "--wait", "--pipe", "--collect",
            "--unit=" + name, "--uid=" + str(os.getuid()), "--gid=" + str(os.getgid())]
    # Only add the verified KVM group to this transient unit.
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        info = os.lstat("/dev/kvm")
        group = grp.getgrnam("kvm")
        host.check(stat.S_ISCHR(info.st_mode) and info.st_uid == 0
                   and info.st_gid == group.gr_gid and group.gr_gid > 0
                   and info.st_mode & 0o060 == 0o060, "kvm_group_unavailable")
        args.append("--property=SupplementaryGroups=kvm")
    args.extend(["--property=MemoryMax=10G", "--property=MemorySwapMax=0",
                 "--property=CPUQuota=200%", "--property=TasksMax=512",
                 "--property=KillMode=control-group",
                 "--property=RuntimeMaxSec=" + str(runtime_max_sec),
                 "--property=TimeoutStopSec=10", "--property=NoNewPrivileges=yes",
                 "--property=DeviceAllow=/dev/kvm rw", "--property=PrivateDevices=no",
                 "--", *cmd])
    return args


def child(name):
    step = "check_cgroup"
    try:
        leaf = host.group()
        host.check(leaf == host.ROOT / "system.slice" / name, "placement")
        step = "check_uid"
        host.check(os.getuid() != 0 and len(os.sched_getaffinity(0)) >= 2, "service_identity")
        step = "check_headroom"
        host.check(host.headroom(leaf.parent, 11*host.GIB) >= 11*host.GIB, "service_ancestors")
        step = "open_kvm"
        with open("/dev/kvm", "r+b", buffering=0) as device:
            step = "ioctl_kvm"
            api = fcntl.ioctl(device, 0xAE00)  # KVM_GET_API_VERSION, no VM creation
        step = "check_kvm_api"
        host.check(api == 12, "kvm_api")
        step = "counters"
        print(json.dumps(dict(host.counters(leaf), unit=name, uid=os.getuid(), kvm_api=api)))
    except (ValueError, OSError) as exc:
        detail = {"stage": "child", "step": step, "error": type(exc).__name__}
        if isinstance(exc, ValueError) and str(exc).isascii():
            detail["label"] = str(exc)[:64]
        elif isinstance(exc, OSError) and exc.errno is not None:
            detail["errno"] = exc.errno
        print(json.dumps(detail, sort_keys=True))
        raise SystemExit(3)


def _classify_called_process_error(exc):
    child_detail = None
    if exc.stdout:
        try:
            parsed = json.loads(exc.stdout)
            if isinstance(parsed, dict) and parsed.get("stage") == "child":
                child_detail = parsed
        except (ValueError, UnicodeDecodeError):
            pass
    if child_detail is not None:
        return "child_failed", child_detail
    stderr_text = (exc.stderr or b"").decode("utf-8", errors="replace").lower()
    if "sudo:" in stderr_text or "a password is required" in stderr_text:
        return "sudo_failed", None
    return "systemd_run_failed", None


def main():
    report = dict(launch_authorized=False, guest_started=False, placement="HOLD")
    try:
        home = Path(os.environ.get("RUNNER_TEMP", ".")).resolve(strict=True)
        report["preflight"] = host.preflight(home)
        host.check(not report["preflight"]["failed"], "preflight")
        distro = platform.freedesktop_os_release()
        host.check(os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
                   and distro.get("ID") == "ubuntu" and distro.get("VERSION_ID") == "26.04"
                   and os.environ.get("RUNNER_ARCH") == "X64" and os.getuid() != 0, "venue")
        name = unit()
        leaf = host.ROOT / "system.slice" / name
        host.check(host.absent(leaf), "unit_in_use")
        report["runner_kvm_rw"] = os.access("/dev/kvm", os.R_OK | os.W_OK)
        with tempfile.TemporaryDirectory(dir=home) as tmp:
            result = subprocess.run(service_args(name), timeout=80, check=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            observed = json.loads(result.stdout)
            host.check(isinstance(observed, dict) and observed.get("unit") == name
                       and observed.get("uid") == os.getuid() and observed.get("kvm_api") == 12
                       and observed.get("memory_max_bytes") == host.MAX_RAM, "unit_evidence")
            report["observed"] = observed
        end = time.monotonic() + 10
        while not host.absent(leaf) and time.monotonic() < end:
            time.sleep(0.1)
        host.check(host.absent(leaf) and host.absent(tmp)
                   and host.port_free(host.PORT), "residue")
        report["unit_removed"] = True
        report["placement"] = "HOST_CHECK_ONLY"
    except subprocess.CalledProcessError as exc:
        report["failure"] = type(exc).__name__
        report["returncode"] = exc.returncode
        reason, child_detail = _classify_called_process_error(exc)
        report["reason"] = reason
        if child_detail is not None:
            report["child_error"] = child_detail
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
        report["failure"] = type(exc).__name__
        if isinstance(exc, KeyError) and exc.args and "kvm" in str(exc):
            report["reason"] = "kvm_group_missing"
        elif isinstance(exc, ValueError) and str(exc).isascii():
            report["reason"] = str(exc)[:64]
    print(json.dumps(report, sort_keys=True))
    return 0 if report["placement"] == "HOST_CHECK_ONLY" else 2


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--child":
        child(sys.argv[2])
    elif len(sys.argv) == 1:
        raise SystemExit(main())
    else:
        raise SystemExit(2)
