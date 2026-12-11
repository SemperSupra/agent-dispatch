#!/usr/bin/env python3
"""Resource evidence primitives; never authorize a native guest launch.

The exact 26.0.0-BETA.3 public reporting.realtime event schema documents
physical_memory_total/available in bytes. Its private implementation is
not an admitted method. A later native observer must bind the event to
the fresh disposable guest and enforce an independent deadline.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import shutil
import time

from truenas_session_manifest import SessionError


def available_mem_bytes(text):
    rows = [line.split() for line in text.splitlines() if line.startswith("MemAvailable:")]
    if len(rows) != 1 or len(rows[0]) != 3 or rows[0][2] != "kB":
        raise SessionError("host MemAvailable missing or ambiguous")
    value = rows[0][1]
    if not value.isascii() or not value.isdecimal():
        raise SessionError("invalid host available memory")
    return int(value) * 1024


def host_sample(state_dir):
    if state_dir.is_symlink() or not state_dir.is_dir():
        raise SessionError("host sampling requires an existing state filesystem directory")
    memory = available_mem_bytes(pathlib.Path("/proc/meminfo").read_text(encoding="utf-8"))
    return {
        "schema": "truenas-hot-host-resource-sample/v1",
        "host_available_memory_bytes": memory,
        "state_filesystem_free_bytes": shutil.disk_usage(state_dir).free,
        "captured_monotonic_ns": time.monotonic_ns(),
        "native_guest_running_observed": False,
        "cgroup_limit_observed": False,
        "resource_admission_inferred": False,
    }


def project_guest_memory(fields, installed_bytes):
    """Project only the documented memory fields from a trusted event.

    No event identity/freshness or transport is established by this function.
    Fail closed on default/missing/invalid metrics.
    """
    if type(installed_bytes) is not int or installed_bytes <= 0:
        raise SessionError("installed memory identity missing")
    if not isinstance(fields, dict) or not isinstance(fields.get("memory"), dict):
        raise SessionError("reporting event memory fields missing")
    memory = fields["memory"]
    total = memory.get("physical_memory_total")
    available = memory.get("physical_memory_available")
    if type(total) is not int or type(available) is not int:
        raise SessionError("invalid reporting memory metric type")
    if total != installed_bytes or available < 0 or available > total:
        raise SessionError("reporting memory metric identity or range mismatch")
    return {
        "schema": "truenas-hot-guest-memory-projection/v1",
        "metric_source": "reporting.realtime",
        "guest_installed_memory_bytes": total,
        "guest_available_memory_bytes": available,
        "event_identity_and_freshness_proven": False,
        "resource_admission_inferred": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host-sample", type=pathlib.Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(host_sample(args.host_sample), sort_keys=True))
    except (OSError, SessionError) as exc:
        print(json.dumps({"schema": "truenas-hot-host-resource-sample/v1",
                          "classification": "OBSERVATION_REFUSED", "error_type": type(exc).__name__}))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
