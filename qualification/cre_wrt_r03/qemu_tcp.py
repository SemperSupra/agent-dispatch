#!/usr/bin/env python3
"""Bounded QEMU Ethernet observatory; synthetic Alpine guest, NOT WRT board emulation."""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import urllib.request

VERSION = "v3.22"
BASE = f"https://dl-cdn.alpinelinux.org/alpine/{VERSION}/releases/x86_64/netboot"
RESULT = Path(os.environ.get("CRE_QEMU_OUTPUT", "/tmp/cre-qemu-net"))
RESULT.mkdir(parents=True, exist_ok=True)
PORT = 18080
MARKER = b"CRE-WRT-QEMU-TCP-OBSERVATORY-20261130"
report = {
    "schema": "cre-vdev-qemu-network-r03-v1",
    "claim_ceiling": "GENERIC_QEMU_E1000_TCP_ONLY_NOT_ARMADA_OR_MARVELL",
    "hardware_wrt3200_emulated": False,
    "firmware_8964_executed": False,
    "firmware_8887_executed": False,
    "cre_native_runtime_connected": False,
    "security": {"public_only": True, "host_bind": "127.0.0.1", "guest_outbound": "restricted", "hardware_effects": "DENIED"},
    "observations": {}, "verdict": "NOT_RUN"
}

def write():
    (RESULT / "verdict.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

try:
    import pexpect
    images = {}
    for name in ("vmlinuz-virt", "initramfs-virt"):
        url = f"{BASE}/{name}"
        data = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent":"CRE-public-QEMU-R03/1"}), timeout=65).read()
        if not (100000 < len(data) < 30000000):
            raise RuntimeError("unexpected upstream image size")
        path = RESULT / name
        path.write_bytes(data)
        images[name] = {"source": url, "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    report["images"] = images

    argv = [
        "qemu-system-x86_64", "-nodefaults", "-machine", "q35,accel=tcg", "-cpu", "qemu64",
        "-m", "768", "-smp", "1", "-no-reboot", "-display", "none", "-monitor", "none",
        "-serial", "stdio", "-kernel", str(RESULT / "vmlinuz-virt"),
        "-initrd", str(RESULT / "initramfs-virt"),
        "-append", "console=ttyS0 quiet",
        "-netdev", f"user,id=lan,restrict=on,hostfwd=tcp:127.0.0.1:{PORT}-10.0.2.15:8080",
        "-device", "e1000,netdev=lan",
        "-object", f"filter-dump,id=pcap0,netdev=lan,file={RESULT / 'ethernet.pcap'}"
    ]
    report["qemu_version"] = subprocess.check_output(["qemu-system-x86_64", "--version"], text=True).splitlines()[0]
    report["qemu_args"] = argv[1:]
    q = pexpect.spawn(argv[0], argv[1:], encoding="utf-8", timeout=110, logfile=open(RESULT / "serial.log", "w"))
    try:
        n = q.expect([r"(?:~|/|localhost:~|\w+:~)\s*#", r"login:\s*", r"(?i)emergency mode", pexpect.EOF, pexpect.TIMEOUT], timeout=110)
        if n == 1:
            q.sendline("root")
            q.expect(r"#", timeout=45)
        elif n != 0:
            raise RuntimeError(f"guest did not reach shell: pattern={n}; tail={q.before[-500:]}")
        q.sendline("modprobe e1000 2>/dev/null || true; ip link set lo up; ip link set eth0 up; ip addr add 10.0.2.15/24 dev eth0 2>/dev/null || true; busybox nc -l -p 8080 -e /bin/cat >/tmp/nc.log 2>&1 & echo CRE_READY")
        q.expect("CRE_READY", timeout=35)
        q.expect(r"#", timeout=35)
        got = None
        err = None
        for attempt in range(20):
            try:
                with socket.create_connection(("127.0.0.1", PORT), timeout=3) as peer:
                    peer.settimeout(3)
                    peer.sendall(MARKER)
                    peer.shutdown(socket.SHUT_WR)
                    got = peer.recv(1024)
                break
            except Exception as e:
                err = repr(e)
                time.sleep(1)
        report["observations"]["tcp_payload_matches"] = got == MARKER
        report["observations"]["response_sha256"] = hashlib.sha256(got).hexdigest() if got else None
        report["observations"]["attempts"] = attempt + 1
        if got is None:
            raise RuntimeError(f"guest TCP not reachable: {err}")
        # Negative TCP control: a port without an explicit forward must reject.
        with socket.socket() as s:
            s.settimeout(2)
            denied = s.connect_ex(("127.0.0.1", PORT + 1)) != 0
        report["observations"]["unforwarded_port_denied"] = denied
        q.sendline("ip -brief addr show eth0; echo CRE_STATE_END")
        q.expect("CRE_STATE_END", timeout=12)
        report["observations"]["guest_network_state_sample"] = q.before[-450:]
        report["verdict"] = ("PASS_GENERIC_QEMU_TCP" if report["observations"]["tcp_payload_matches"] and denied else "FAIL_NETWORK_CONTROLS")
    finally:
        q.terminate(force=True)
except Exception as e:
    report["verdict"] = "FAIL_OR_BLOCKED"
    report["error"] = {"type": type(e).__name__, "message": str(e)[:500]}
finally:
    # Do not upload boot images; keep only small packet/header and metadata evidence.
    report["observations"]["pcap_size"] = (RESULT / "ethernet.pcap").stat().st_size if (RESULT / "ethernet.pcap").exists() else 0
    for name in ("vmlinuz-virt", "initramfs-virt"):
        (RESULT / name).unlink(missing_ok=True)
    write()
print(json.dumps({"verdict": report["verdict"], "observations": report["observations"]}, sort_keys=True))
sys.exit(0 if report["verdict"] == "PASS_GENERIC_QEMU_TCP" else 1)
