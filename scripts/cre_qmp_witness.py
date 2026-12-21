#!/usr/bin/env python3
"""Bind CRE's QMP startup and retirement observations to one harness-owned VM."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import signal
import socket
import stat
import struct
import sys


def incarnation(pid):
    raw = Path(f"/proc/{pid}/stat").read_text()
    return int(raw[raw.rindex(")") + 2:].split()[19])


@contextmanager
def owned_process(identity):
    pid = identity["pid"]
    with_start = identity["start_ticks"]
    if pid <= 1 or incarnation(pid) != with_start:
        raise ValueError("QEMU process incarnation changed")
    handle = os.pidfd_open(pid)
    try:
        if incarnation(pid) != with_start:
            raise ValueError("QEMU process changed during pidfd acquisition")
        yield handle
    finally:
        os.close(handle)


class QMP:
    def __init__(self, stream):
        self.stream = stream
        self.command_id = 0

    def receive(self):
        for _ in range(30):
            raw = self.stream.readline(65537)
            if not raw or len(raw) > 65536 or not raw.endswith(b"\n"):
                raise ValueError("incomplete or oversized QMP frame")
            message = json.loads(raw)
            if isinstance(message, dict) and "event" not in message:
                return message
        raise ValueError("QMP reply was not found within the event budget")

    def command(self, name):
        self.command_id += 1
        command = {"execute": name, "id": self.command_id}
        self.stream.write(json.dumps(command).encode() + b"\n")
        reply = self.receive()
        if type(reply.get("id")) is not int or reply["id"] != self.command_id:
            raise ValueError("QMP reply does not match the outstanding command")
        if "error" in reply or "return" not in reply:
            raise ValueError(f"QMP did not accept {name}")
        return reply["return"]


@contextmanager
def owned_channel(session, identity):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(4)
        conn.connect(str(session / "qmp.sock"))
        credentials = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        pid, uid, _ = struct.unpack("3i", credentials)
        if pid != identity["pid"] or uid != os.geteuid() or incarnation(pid) != identity["start_ticks"]:
            raise ValueError("QMP peer is not the owned QEMU incarnation")
        with conn.makefile("rwb", buffering=0) as stream:
            qmp = QMP(stream)
            if "QMP" not in qmp.receive():
                raise ValueError("missing QMP greeting")
            qmp.command("qmp_capabilities")
            yield qmp


def observe(session, evidence):
    pid = int((session / "qemu.pid").read_text())
    if pid <= 1:
        raise ValueError("invalid QEMU PID")
    identity = {"pid": pid, "start_ticks": incarnation(pid)}
    with owned_process(identity):
        with owned_channel(session, identity) as qmp:
            # Only an identity corroborated by the QMP peer is eligible for
            # later actuation or fallback cleanup.
            with (session / "incarnation.json").open("x") as pin:
                json.dump(identity, pin)
            kvm = qmp.command("query-kvm")
            status = qmp.command("query-status")
            evidence.update(peer_verified=True, kvm=kvm, status=status)
            if kvm.get("enabled") is not True or status.get("running") is not True:
                raise ValueError("expected a running, KVM-accelerated guest")


def process_exited(handle, timeout):
    return bool(select.select([handle], [], [], timeout)[0])


def retire(session, evidence):
    identity = json.loads((session / "incarnation.json").read_text())
    with owned_process(identity) as handle:
        try:
            with owned_channel(session, identity) as qmp:
                qmp.command("quit")
                evidence.update(peer_verified=True, quit_acknowledged=True)
            if not process_exited(handle, 8):
                raise ValueError("QEMU did not exit after the quit acknowledgement")
        finally:
            # A failed QMP exchange permits only cleanup of the pinned child.
            # Forced retirement cannot satisfy the normal lifecycle oracle.
            if not process_exited(handle, 0):
                evidence["forced_retirement"] = True
                for sig in (signal.SIGTERM, signal.SIGKILL):
                    try:
                        signal.pidfd_send_signal(handle, sig)
                    except ProcessLookupError:
                        break
                    if process_exited(handle, 3):
                        break
            evidence["process_exited"] = process_exited(handle, 0)
            evidence["socket_absent"] = not os.path.lexists(session / "qmp.sock")
    if not evidence["socket_absent"]:
        raise ValueError("QMP socket remains after QEMU exit")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("observe", "retire"))
    parser.add_argument("session", type=Path)
    args = parser.parse_args(argv)
    evidence = {"operation": args.operation, "ok": False}
    try:
        directory = args.session.lstat()
        if not stat.S_ISDIR(directory.st_mode) or directory.st_mode & 0o077 or directory.st_uid != os.geteuid():
            raise ValueError("expected a private, owned QMP session directory")
        (observe if args.operation == "observe" else retire)(args.session, evidence)
        evidence["ok"] = True
    except (OSError, ValueError, KeyError) as exc:
        evidence["error"] = str(exc)
    print(json.dumps(evidence, sort_keys=True))
    return 0 if evidence["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
