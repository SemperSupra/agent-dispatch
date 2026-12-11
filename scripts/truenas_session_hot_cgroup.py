#!/usr/bin/env python3
"""Read-only cgroup-v2 headroom observation for the public Linux runner.

Unobservable or nonstandard layouts remain explicitly unqualified.
This does not prove a future QEMU process's placement or resource admission.
"""
from __future__ import annotations

import argparse
import json
import pathlib

from truenas_session_hot_resources import host_sample
from truenas_session_manifest import SessionError

CGROOT = pathlib.Path("/sys/fs/cgroup")


def parse_cgroup_path(text):
    rows = [line[3:] for line in text.splitlines() if line.startswith("0::")]
    if len(rows) != 1 or not rows[0].startswith("/"):
        raise SessionError("unified cgroup path not established")
    path = pathlib.PurePosixPath(rows[0])
    if ".." in path.parts or str(path) != rows[0]:
        raise SessionError("noncanonical cgroup path")
    return path


def verify_mount(text):
    matches = []
    for line in text.splitlines():
        left, sep, right = line.partition(" - ")
        if not sep:
            continue
        a, b = left.split(), right.split()
        if len(a) >= 5 and b and b[0] == "cgroup2" and a[4] == str(CGROOT):
            matches.append(a[3])
    if matches != ["/"]:
        raise SessionError("full unified cgroup mount not established")


def read_counter(path, *, allow_max=False):
    if path.is_symlink() or not path.is_file():
        raise SessionError("cgroup counter not observable")
    value = path.read_text(encoding="ascii").strip()
    if allow_max and value == "max":
        return None
    if not value.isascii() or not value.isdecimal():
        raise SessionError("invalid cgroup memory counter")
    return int(value)


def hierarchy_headroom(root, relative):
    current = root
    headrooms = []
    bounded = 0
    levels = 0
    for part in relative.parts[1:]:
        current = current / part
        if current.is_symlink() or not current.is_dir():
            raise SessionError("cgroup hierarchy not observable")
        limit = read_counter(current / "memory.max", allow_max=True)
        usage = read_counter(current / "memory.current")
        levels += 1
        if limit is not None:
            bounded += 1
            headrooms.append(max(0, limit - usage))
    return {"ancestor_levels_observed": levels, "bounded_ancestor_levels": bounded,
            "cgroup_headroom_bytes": min(headrooms) if headrooms else None,
            "cgroup_hierarchy_observed": True}


def sample(state_dir):
    base = host_sample(state_dir)
    try:
        verify_mount(pathlib.Path("/proc/self/mountinfo").read_text(encoding="utf-8"))
        relative = parse_cgroup_path(pathlib.Path("/proc/self/cgroup").read_text(encoding="utf-8"))
        hierarchy = hierarchy_headroom(CGROOT, relative)
    except (OSError, SessionError, ValueError):
        return {**base, "schema": "truenas-hot-effective-resource-sample/v1",
                "cgroup_hierarchy_observed": False, "effective_available_memory_bytes": None,
                "qemu_cgroup_placement_proven": False}
    headroom = hierarchy["cgroup_headroom_bytes"]
    effective = base["host_available_memory_bytes"]
    if headroom is not None:
        effective = min(effective, headroom)
    return {**base, **hierarchy, "schema": "truenas-hot-effective-resource-sample/v1",
            "cgroup_limit_observed": True, "effective_available_memory_bytes": effective,
            "qemu_cgroup_placement_proven": False,
            "resource_admission_inferred": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host-sample", type=pathlib.Path, required=True)
    args = parser.parse_args()
    print(json.dumps(sample(args.host_sample), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
