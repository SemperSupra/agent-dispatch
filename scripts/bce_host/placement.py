"""One fixed host-only placement check. Does not boot a guest or reserve a slot."""
import fcntl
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


def service_args(name):
    return ["sudo", "-n", "systemd-run", "--quiet", "--wait", "--pipe", "--collect",
            "--unit=" + name, "--uid=" + str(os.getuid()), "--gid=" + str(os.getgid()),
            "--property=MemoryMax=10G", "--property=MemorySwapMax=0",
            "--property=CPUQuota=200%", "--property=TasksMax=512",
            "--property=KillMode=control-group", "--property=RuntimeMaxSec=60",
            "--property=TimeoutStopSec=10", "--property=NoNewPrivileges=yes",
            "--", "/usr/bin/python3", "-IB", str(Path(__file__).resolve()), "--child", name]


def child(name):
    leaf = host.group()
    host.check(leaf == host.ROOT / "system.slice" / name, "placement")
    host.check(os.getuid() != 0 and len(os.sched_getaffinity(0)) >= 2, "service_identity")
    host.check(host.headroom(leaf.parent, 11*host.GIB) >= 11*host.GIB, "service_ancestors")
    with open("/dev/kvm", "r+b", buffering=0) as device:
        api = fcntl.ioctl(device, 0xAE00)  # KVM_GET_API_VERSION, no VM creation
    host.check(api == 12, "kvm_api")
    print(json.dumps(dict(host.counters(leaf), unit=name, uid=os.getuid(), kvm_api=api)))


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
    except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
        report["failure"] = type(exc).__name__
    print(json.dumps(report, sort_keys=True))
    return 0 if report["placement"] == "HOST_CHECK_ONLY" else 2


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--child":
        child(sys.argv[2])
    elif len(sys.argv) == 1:
        raise SystemExit(main())
    else:
        raise SystemExit(2)
