#!/usr/bin/env python3
"""One bounded read-only native witness for the already-owned disposable guest."""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import time

from cre_qmp_witness import owned_process, owned_channel, incarnation, process_exited
from truenas_outer_qemu_profile import sha256_file
from truenas_session_hot_cgroup import parse_cgroup_path, verify_mount, hierarchy_headroom, CGROOT
from truenas_session_hot_resources import host_sample
from truenas_session_hot_observer import observe_guest, compare, digest, VERSION
from truenas_session_hot_telemetry import observe_memory
from truenas_middleware_ddp_probe import WebSocket, ddp_call, wait_for


def forwarding_witness(pid, expected):
    """Observe only the owned QEMU loopback listeners and exact guest ports."""
    if len(expected) != 2 or len(set(expected)) != 2:
        raise RuntimeError("expected two distinct disposable forwarding bindings")
    proc = pathlib.Path(f"/proc/{pid}")
    args = (proc / "cmdline").read_bytes().decode("utf-8").split("\\0")
    netdevs = [args[i + 1] for i, value in enumerate(args[:-1]) if value == "-netdev"]
    if len(netdevs) != 1 or not netdevs[0].startswith("user,"):
        raise RuntimeError("owned user-mode forwarding configuration missing")
    configured = set(netdevs[0].split(","))
    inodes = set()
    for fd in (proc / "fd").iterdir():
        try:
            link = os.readlink(fd)
        except FileNotFoundError:
            continue
        if link.startswith("socket:[") and link.endswith("]"):
            inodes.add(link[8:-1])
    listeners = set()
    for line in (proc / "net/tcp").read_text().splitlines()[1:]:
        cols = line.split()
        if len(cols) >= 10 and cols[3] == "0A" and cols[9] in inodes:
            listeners.add(cols[1])
    for host_port, guest_port in expected.items():
        if type(host_port) is not int or not 1 <= host_port <= 65535 or guest_port not in (80, 443, 30401):
            raise RuntimeError("unexpected disposable forwarding profile")
        if f"hostfwd=tcp:127.0.0.1:{host_port}-:{guest_port}" not in configured:
            raise RuntimeError("owned QEMU forwarding configuration mismatch")
        if f"0100007F:{host_port:04X}" not in listeners:
            raise RuntimeError("owned QEMU loopback listener missing")
    return {"forwarding_verified": True, "owned_loopback_listener_count": len(expected),
            "guest_port_roles": sorted(expected.values()), "raw_process_args_retained": False}


def process_witness(session, selection, expected_forwarding=None):
    identity = json.loads((session / "incarnation.json").read_text())
    pid = identity["pid"]
    with owned_process(identity) as handle:
        with owned_channel(session, identity) as qmp:
            kvm = qmp.command("query-kvm")
            status = qmp.command("query-status")
            if kvm.get("enabled") is not True or status.get("running") is not True:
                raise RuntimeError("owned process not running under KVM")
            exe = pathlib.Path(f"/proc/{pid}/exe")
            if str(exe.resolve(strict=True)) != selection["executable"] or sha256_file(exe) != selection["executable_sha256"]:
                raise RuntimeError("running executable identity mismatch")
            verify_mount(pathlib.Path("/proc/self/mountinfo").read_text())
            proc_cgroup = pathlib.Path(f"/proc/{pid}/cgroup")
            original = proc_cgroup.read_text()
            hierarchy = hierarchy_headroom(CGROOT, parse_cgroup_path(original))
            base = host_sample(session.parent)
            forward = forwarding_witness(pid, expected_forwarding) if expected_forwarding else {}
            headroom = hierarchy["cgroup_headroom_bytes"]
            effective = base["host_available_memory_bytes"]
            if headroom is not None:
                effective = min(effective, headroom)
            if (proc_cgroup.read_text() != original or incarnation(pid) != identity["start_ticks"]
                    or process_exited(handle, 0)):
                raise RuntimeError("owned process changed during observation")
            return {**base, **hierarchy,
                    "schema": "truenas-hot-effective-resource-sample/v1",
                    "effective_available_memory_bytes": effective,
                    "cgroup_limit_observed": True,
                    "qemu_cgroup_placement_proven": True,
                    "native_guest_running_observed": True,
                    "runtime_executable_sha256": selection["executable_sha256"],
                    "qmp_peer_verified": True, "kvm_enabled": True,
                    "resource_admission_inferred": False, **forward}


def discover_guest(port, tls, password_file):
    ws = WebSocket("127.0.0.1", port, timeout=8, tls=tls)
    try:
        ws.send_json({"msg": "connect", "version": "1", "support": ["1"]})
        if wait_for(ws, lambda m: m.get("msg") in {"connected", "failed"}).get("msg") != "connected":
            raise RuntimeError("connection refused")
        password = password_file.read_text().strip()
        auth = ddp_call(ws, "1", "auth.login_ex", [{"mechanism": "PASSWORD_PLAIN",
                        "username": "truenas_admin", "password": password}])
        if not isinstance(auth, dict) or auth.get("response_type") != "SUCCESS":
            raise RuntimeError("authentication refused")
        if ddp_call(ws, "2", "system.version", []) != "TrueNAS-" + VERSION:
            raise RuntimeError("guest version mismatch")
        host_id = ddp_call(ws, "3", "system.host_id", [])
        if not isinstance(host_id, str) or not host_id:
            raise RuntimeError("guest identity missing")
        return digest(host_id)
    finally:
        ws.close()


def guest_witness(port, tls, password_file):
    report = {"schema": "truenas-native-hot-observation/v1",
              "classification": "NATIVE_OBSERVATION_INCOMPLETE",
              "native_product_executed": False, "native_launch_authorized": False,
              "source_sample_age_proven": False}
    started = time.monotonic()
    stage = "guest-identity"
    try:
        identity = discover_guest(port, tls, password_file)
        stage = "baseline"
        baseline = observe_guest(port, tls, password_file, identity)
        report["baseline"] = baseline
        stage = "reporting-event"
        telemetry = observe_memory(port, tls, password_file, baseline)
        report["memory"] = telemetry
        stage = "repeat-inventory"
        after = observe_guest(port, tls, password_file, identity)
        report["after"] = after
        stage = "comparison"
        comparison = compare(baseline, baseline, after, min_storage_bytes=1024**3)
        report["comparison"] = comparison
        if comparison["classification"] != "OBSERVATION_CLEAN_NOT_ADMITTED":
            raise RuntimeError("read-only baseline changed or health/storage refused")
        report["classification"] = "NATIVE_OBSERVATION_SUPPORTED_NOT_ADMITTED"
    except Exception as exc:
        report["failed_stage"] = stage
        report["error_type"] = type(exc).__name__
    report["elapsed_seconds"] = round(time.monotonic() - started, 3)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    proc = sub.add_parser("process")
    proc.add_argument("--session", type=pathlib.Path, required=True)
    proc.add_argument("--selection", type=pathlib.Path, required=True)
    proc.add_argument("--middleware-port", type=int)
    proc.add_argument("--middleware-tls", action="store_true")
    proc.add_argument("--lite-host-port", type=int)
    guest = sub.add_parser("guest")
    guest.add_argument("--port", type=int, required=True)
    guest.add_argument("--password-file", type=pathlib.Path, required=True)
    guest.add_argument("--tls", action="store_true")
    args = parser.parse_args()
    try:
        if args.mode == "process":
            selection = json.loads(args.selection.read_text())
            if selection.get("profile") != "stock":
                raise RuntimeError("native observation candidate is stock-only")
            forwarding = None
            if args.middleware_port is not None or args.lite_host_port is not None:
                if args.middleware_port is None or args.lite_host_port is None or args.middleware_port == args.lite_host_port:
                    raise RuntimeError("incomplete or conflicting forwarding witness")
                forwarding = {args.middleware_port: 443 if args.middleware_tls else 80, args.lite_host_port: 30401}
            print(json.dumps(process_witness(args.session, selection, forwarding), sort_keys=True))
            return 0
        if not 1 <= args.port <= 65535:
            raise ValueError("invalid loopback port")
        report = guest_witness(args.port, args.tls, args.password_file)
        print(json.dumps(report, sort_keys=True))
        return 0 if report["classification"] == "NATIVE_OBSERVATION_SUPPORTED_NOT_ADMITTED" else 2
    except Exception as exc:
        print(json.dumps({"classification": "NATIVE_OBSERVATION_INCOMPLETE",
                          "error_type": type(exc).__name__}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
