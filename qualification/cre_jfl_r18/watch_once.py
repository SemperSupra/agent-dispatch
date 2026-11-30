#!/usr/bin/env python3
"""JFL R18: one bounded local HIL presence -> pinned SSH read-only probe.

Not a network/cloud service or generic remote-command agent. A trusted LOCAL
owner controller must be running this command to receive an enrolled Nano's
existing R15 HMAC beacon. Only the existing R16 constant read-only SSH sensor
may execute, with explicit one-session authorization.
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "cre_jfl_r16"))
import pinned_ssh

SCHEMA = "cre.jfl.local-hil-watch-once/1"
ACK = "I_AUTHORIZE_ONE_LOCAL_READONLY_HIL_SSH_PROBE"
MAX_WINDOW = 120
MAX_OUTPUT = 4096

def valid_bind(bind):
    import socket
    try:
        host, porttext = bind.rsplit(":", 1)
        host = host.strip("[]")
        ip = ipaddress.ip_address(host)
        port = int(porttext)
    except (ValueError, TypeError):
        raise ValueError("numeric explicit private/loopback listen IP:port required")
    if (not (ip.is_private or ip.is_loopback)
            or ip.is_unspecified or ip.is_multicast
            or ip.is_link_local or not 1024 <= port <= 65535):
        raise ValueError("refuse public, wildcard, link-local or privileged listener")
    return str(ip), port

def eligible(args):
    folder = args.controller_dir.resolve()
    if args.controller_dir.is_symlink():
        raise ValueError("symlinked controller enrollment directory refused")
    did = pinned_ssh.desc(folder)
    keyfile = pinned_ssh.private_file(folder / "enrollment.key")
    admission = json.loads(pinned_ssh.private_file(
        folder / "hostkey-admission.json").read_text())
    known = pinned_ssh.private_file(folder / "known_hosts")
    identity = pinned_ssh.private_file(args.ssh_private_key)
    if not pinned_ssh.USER.fullmatch(args.ssh_user) or args.ssh_user == "root":
        raise ValueError("existing non-root stock OS user required")
    if (admission.get("schema") != pinned_ssh.SCHEMA
        or admission.get("device_id") != did
        or admission.get("known_host_alias") != did
        or admission.get("strict_host_key_checking_required") is not True
        or admission.get("host_key_algorithm") != "ssh-ed25519"):
        raise ValueError("host-key enrollment does not match exact owner device")
    pins = known.read_text().strip().splitlines()
    if len(pins) != 1 or not pins[0].startswith(did + " ssh-ed25519 "):
        raise ValueError("no single exact known-hosts pin for owner device")
    if (pinned_ssh.fingerprint(pinned_ssh.hostpub(
            pins[0].split(" ", 1)[1].encode()))
            != admission.get("host_key_sha256")):
        raise ValueError("host-key fingerprint mismatch")
    if not 1 <= args.window <= MAX_WINDOW:
        raise ValueError("read-only observation window exceeds 120 seconds")
    valid_bind(args.bind)
    if args.execute and args.ack != ACK:
        raise ValueError("explicit single-session local SSH acknowledgment required")
    if args.ack and not args.execute:
        raise ValueError("SSH acknowledgment without execute is ambiguous")
    executable = args.listener
    if (executable.is_symlink() or not executable.is_file()
        or not os.access(executable, os.X_OK)):
        raise ValueError("R15 source-built bounded local listener is required")
    if args.presence.resolve() == args.output.resolve():
        raise ValueError("presence and SSH receipt must be separate")
    pinned_ssh.no_overwrite(args.presence)
    pinned_ssh.no_overwrite(args.output)
    if (args.presence.parent.resolve() != folder
        or args.output.parent.resolve() != folder):
        raise ValueError("read-only evidence must remain inside owner-private controller directory")
    if stat.S_IMODE(folder.stat().st_mode) & 0o077:
        raise ValueError("private controller folder permissions not private")
    return did, keyfile

def watch(args):
    did, key = eligible(args)
    command = [
        str(args.listener), "-mode", "listen",
        "-key", str(key), "-id", did,
        "-bind", args.bind,
        "-window", str(args.window),
        "-receipt", str(args.presence)
    ]
    # No remote SSH command may run without the R15 independently HMAC-
    # authenticated signed presence record. No polling loop or scheduler.
    p = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       text=True, timeout=args.window + 5)
    if p.returncode or not args.presence.is_file():
        raise ValueError("no valid enrolled HMAC LAN beacon within bounded window")
    if len(p.stdout) > MAX_OUTPUT or len(p.stderr) > MAX_OUTPUT:
        raise ValueError("unbounded local observation result")
    proof = json.loads(pinned_ssh.private_file(args.presence).read_text())
    if (proof.get("schema") != "cre.jfl.local-hil-presence/1"
        or proof.get("status") != "ENROLLED_LOCAL_DEVICE_SEEN_READONLY"
        or proof.get("device_id") != did
        or proof.get("device_commands_executed") is not False
        or proof.get("pass") is not True):
        raise ValueError("inconsistent signed-presence receipt from local listener")
    # This R16 module is the ONLY available SSH execution surface. It checks
    # a fresh private presence receipt AND exact independent ED25519 host pin.
    observed = pinned_ssh.observe(
        args.controller_dir, args.presence, args.ssh_user,
        args.ssh_private_key, args.output, args.execute
    )
    if observed.get("pass") is not True:
        raise ValueError("read-only pinned-SSH observation not admitted")
    result = {
        "schema": SCHEMA, "pass": True,
        "device_id": did,
        "mode": ("AUTHENTICATED_LOCAL_PRESENCE_PLUS_PINNED_READONLY_SSH"
                 if args.execute else "AUTHENTICATED_LOCAL_PRESENCE_ONLY"),
        "read_only_ssh_executed": args.execute,
        "private_ssh_evidence_written": bool(args.execute and args.output.is_file()),
        "physical_owner_jetson_identified": False,
        "physical_boot_chain_qualified": False,
        "stock_backup_or_recovery_verified": False,
        "remote_mutation_or_flash_authorized": False,
        "generic_cre_runtime_connected": False
    }
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--controller-dir", type=Path, required=True)
    parser.add_argument("--listener", type=Path, required=True)
    parser.add_argument("--bind", required=True)
    parser.add_argument("--ssh-user", required=True)
    parser.add_argument("--ssh-private-key", type=Path, required=True)
    parser.add_argument("--presence", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--window", type=int, default=30)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--ack", default="")
    args = parser.parse_args()
    try:
        result = watch(args)
        print(json.dumps(result, sort_keys=True, indent=2))
        return 0
    except (ValueError, OSError, json.JSONDecodeError,
            subprocess.TimeoutExpired) as exc:
        print("JFL_LOCAL_HIL_WATCH_REFUSED: " + str(exc)[:250], file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
