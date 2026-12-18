"""Linux host evidence for one stock disposable guest. No dispatch or guest mutation."""
import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import platform
import re
import shutil
import select
import socket
import stat
import time

GIB = 1 << 30
MAX_RAM = 10 * GIB
PORT = 15431
ROOT = Path("/sys/fs/cgroup")


def check(ok, label):
    if not ok:
        raise ValueError(label)


def number(path):
    value = path.read_text().strip()
    check(value.isascii() and value.isdecimal(), "counter_unavailable")
    return int(value)


def group(pid="self"):
    rows = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
    check(len(rows) == 1 and rows[0].startswith("0::/"), "non_unified")
    rel = rows[0][4:]
    check(all(part not in (".", "..") for part in rel.split("/")), "relative_group")
    mounts = [r.split() for r in Path("/proc/self/mountinfo").read_text().splitlines()
              if " - cgroup2 " in r and r.split()[4] == str(ROOT)]
    check(len(mounts) == 1 and mounts[0][3] == "/", "partial_hierarchy")
    return ROOT / rel


def headroom(leaf, host):
    check(leaf == ROOT or ROOT in leaf.parents, "outside_hierarchy")
    size = host
    while leaf != ROOT:
        for key in ("memory.max", "memory.high"):
            if (leaf / key).read_text().strip() != "max":
                size = min(size, max(0, number(leaf / key) - number(leaf / "memory.current")))
        if (leaf / "pids.max").read_text().strip() != "max":
            check(number(leaf / "pids.max") - number(leaf / "pids.current") >= 512,
                  "ancestor_tasks")
        quota, period = (leaf / "cpu.max").read_text().split()
        check(int(period) > 0 and (quota == "max" or int(quota) >= 2*int(period)),
              "ancestor_cpu")
        leaf = leaf.parent
    return size


def port_free(port):
    # No listener. Reject IPv4 or IPv6 competition including wildcard binds.
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::")):
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.bind((address, port))
        except OSError:
            return False
    return True


def preflight(state):
    mem, = [int(line.split()[1])*1024 for line in Path("/proc/meminfo").read_text().splitlines()
            if line.startswith("MemAvailable:") and line.endswith(" kB")]
    try:
        effective = headroom(group(), mem)
    except (OSError, ValueError):
        effective = None
    kvm = Path("/dev/kvm")
    disk = shutil.disk_usage(state).free
    cores = len(os.sched_getaffinity(0))
    tests = dict(linux_amd64=platform.system() == "Linux" and platform.machine() == "x86_64",
                 cpu=cores >= 2, disk=disk >= 28*GIB, memory=mem >= 11*GIB,
                 unified_headroom=effective is not None and effective >= 11*GIB,
                 kvm_device=kvm.exists() and stat.S_ISCHR(kvm.stat().st_mode),
                 systemd=Path("/run/systemd/system").is_dir() and bool(shutil.which("systemd-run")),
                 registry_port_free=port_free(PORT))
    return dict(checks=tests, failed=[k for k, v in tests.items() if not v],
                cpu_count=cores, free_bytes=disk, available_bytes=mem, effective_bytes=effective,
                sampled_ns=time.monotonic_ns(), launch_authorized=False)


def counters(leaf):
    check(leaf != ROOT and ROOT in leaf.parents, "dedicated_group_required")
    check(number(leaf / "memory.max") == MAX_RAM and number(leaf / "memory.swap.max") == 0,
          "memory_policy")
    quota, period = map(int, (leaf / "cpu.max").read_text().split())
    check(period > 0 and quota == 2*period, "cpu_policy")
    check(number(leaf / "pids.max") == 512, "task_policy")
    events = dict(line.split() for line in (leaf / "memory.events").read_text().splitlines())
    check(all(events.get(key) == "0" for key in ("max", "oom", "oom_kill")), "memory_pressure")
    tasks = dict(line.split() for line in (leaf / "pids.events").read_text().splitlines())
    check(tasks.get("max") == "0", "task_pressure")
    peak = number(leaf / "memory.peak")
    check(0 < peak <= MAX_RAM, "memory_peak")
    return dict(memory_peak_bytes=peak, memory_max_bytes=MAX_RAM,
                tasks_current=number(leaf / "pids.current"), sampled_ns=time.monotonic_ns())


def ports(http, https):
    values = (http, https, PORT)
    check(all(type(p) is int and 1024 <= p <= 65535 for p in values)
          and len(set(values)) == 3, "ports")
    return values


def netdev(http, https):
    return "user,id=net0" + "".join(f",hostfwd=tcp:127.0.0.1:{src}-:{dst}"
        for src, dst in zip(ports(http, https), (80, 443, PORT), strict=True))


def check_owner(pid, http, https):
    proc = Path(f"/proc/{pid}")
    args = (proc / "cmdline").read_bytes().decode().split("\0")
    check([args[i+1] for i, a in enumerate(args) if a == "-netdev"] == [netdev(http, https)]
          and sum(a.count("hostfwd=") for a in args) == 3, "wrong_netdev")
    check((proc / "ns/net").stat().st_ino == Path("/proc/self/ns/net").stat().st_ino, "wrong_netns")
    inodes = set()
    for fd in (proc / "fd").iterdir():
        try:
            link = os.readlink(fd)
        except FileNotFoundError:
            continue
        match = re.fullmatch(r"socket:\[(\d+)\]", link)
        if match:
            inodes.add(match[1])
    owned = []
    for name in ("tcp", "tcp6"):
        for line in (proc / "net" / name).read_text().splitlines()[1:]:
            cols = line.split()
            address, port = cols[1].split(":")
            if cols[3] == "0A" and int(port, 16) in ports(http, https):
                check(address == "0100007F" and cols[9] in inodes, "foreign_listener")
                owned.append(int(port, 16))
    check(sorted(owned) == sorted(ports(http, https)), "incomplete_listener_ownership")


def live(session, http, https, leaf, witness, stock, identity):
    """Use the host harness's already authenticated QMP incarnation and stock executable."""
    pid = identity["pid"]
    with witness.owned_process(identity) as handle, witness.owned_channel(session, identity) as channel:
        check(channel.command("query-kvm")["enabled"] is True and
              channel.command("query-status")["running"] is True, "guest_state")
        exe = Path(f"/proc/{pid}/exe")
        selection = stock.resolve("stock")
        check(str(exe.resolve(strict=True)) == selection["executable"]
              and stock.sha256_file(exe) == selection["executable_sha256"], "runtime_drift")
        check(group(pid) == leaf, "unexpected_placement")
        check_owner(pid, http, https)
        measurement = counters(leaf)
        check(group(pid) == leaf and not witness.process_exited(handle, 0), "process_changed")
        return dict(measurement, forwarding_verified=True, kvm=True)


@dataclass(frozen=True)
class Pin:
    fd: int
    device: int
    inode: int
    pid: int
    start_ticks: int
    leaf: Path
    state: Path
    http: int
    https: int


def pin(handle, identity, leaf, state, http, https):
    pid = identity["pid"]
    info = Path(f"/proc/self/fdinfo/{handle}").read_text().splitlines()
    check([int(row.split()[1]) for row in info if row.startswith("Pid:")] == [pid],
          "wrong_pidfd")
    raw = Path(f"/proc/{pid}/stat").read_text()
    ticks = int(raw[raw.rindex(")") + 2:].split()[19])
    check(ticks == identity["start_ticks"], "wrong_start")
    check(leaf.is_dir() and state.is_dir() and state.is_absolute(), "missing_initial_state")
    check(group(pid) == leaf, "placement_changed")
    stat_fd = os.fstat(handle)
    probe = os.pidfd_open(os.getpid())
    try:
        other = os.fstat(probe)
        check((other.st_dev, other.st_ino) != (stat_fd.st_dev, stat_fd.st_ino),
              "pidfd_identity_unavailable")
    finally:
        os.close(probe)
    return Pin(os.dup(handle), stat_fd.st_dev, stat_fd.st_ino, pid, ticks,
               leaf, state, http, https)


def attach(session, http, https, leaf, witness, stock, *, state):
    """Keep the original incarnation pinned across receiver teardown."""
    check(leaf.parent == ROOT / "system.slice" and
          re.fullmatch(r"bce-[0-9]+-1[.]service", leaf.name), "unit_identity")
    identity = json.loads((session / "incarnation.json").read_bytes())
    with witness.owned_process(identity) as handle:
        observed = live(session, http, https, leaf, witness, stock, identity)
        check(identity == json.loads((session / "incarnation.json").read_bytes())
              and not witness.process_exited(handle, 0), "incarnation_drift")
        return pin(handle, identity, leaf, state, http, https), observed


def absent(path):
    path = Path(path)
    try:
        path.lstat()
    except FileNotFoundError:
        return path.parent.is_dir()
    return False


def retirement(binding):
    """Observe from outside the owned cgroup after the host supervisor returns."""
    pidfd, state, leaf = binding.fd, binding.state, binding.leaf
    check(leaf.parent == ROOT / "system.slice" and
          re.fullmatch(r"bce-[0-9]+-1[.]service", leaf.name), "unit_identity")
    http, https = binding.http, binding.https
    current = os.fstat(pidfd)
    check((current.st_dev, current.st_ino) == (binding.device, binding.inode), "replaced_pidfd")
    check(os.readlink(f"/proc/self/fd/{pidfd}") == "anon_inode:[pidfd]", "pidfd_required")
    process_exited = bool(select.select([pidfd], [], [], 0)[0])
    try:
        verify = group()
        check(verify != leaf and leaf not in verify.parents, "observer_not_independent")
        group_absent = absent(leaf)
    except (OSError, ValueError):
        group_absent = False
    checks = dict(process_exited=process_exited is True, group_absent=group_absent is True,
                  scratch_absent=absent(state),
                  ports_free=all(port_free(p) for p in ports(http, https)))
    return dict(checks=checks, host_retired=all(checks.values()), guest_cleanup_proven=False,
                sampled_ns=time.monotonic_ns(), retry_allowed=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("state_filesystem", type=Path)
    report = preflight(parser.parse_args().state_filesystem)
    print(json.dumps(report, sort_keys=True))
    raise SystemExit(2 if report["failed"] else 0)
