#!/usr/bin/env python3
"""Read-only, same-incarnation QMP/process observation for an owned session.

Compose the existing CRE QMP peer and pidfd primitives. A separately admitted
caller supplies the exact owned session and process identity before retirement.
No launch, quit, signal, deletion, polling service, or new privileged endpoint.
Even a consistent observation cannot establish trusted custody, descendants,
guest/storage cleanup, actual KVM effect, or native admission.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import stat
import time

from cre_qmp_witness import incarnation, owned_channel, owned_process, process_exited

SCHEMA = "truenas-scoped-qmp-retirement-observation/v1"
PHASES = frozenset({"installer", "installed"})


class ObservationError(ValueError):
    """Finite refusal without raw process or path details."""


def require(condition, code):
    if not condition:
        raise ObservationError(code)


def digest_ok(value):
    return type(value) is str and len(value) == 64 and value != "0" * 64 and all(
        c in "0123456789abcdef" for c in value)


def inode(info):
    return info.st_dev, info.st_ino


def path_state(path, expected):
    try:
        info = path.lstat()
        return "SAME_DIRECTORY" if stat.S_ISDIR(info.st_mode) and inode(info) == expected else "DIFFERENT_ENTRY"
    except FileNotFoundError:
        return "ABSENT"
    except OSError:
        return "UNAVAILABLE"


def socket_state(directory_fd, expected):
    try:
        info = os.stat("qmp.sock", dir_fd=directory_fd, follow_symlinks=False)
        return ("ORIGINAL_SOCKET_PRESENT" if stat.S_ISSOCK(info.st_mode) and
                inode(info) == expected else "OTHER_ENTRY_PRESENT")
    except FileNotFoundError:
        return "ABSENT"
    except OSError:
        return "UNAVAILABLE"


def process_record(identity):
    try:
        return ("ORIGINAL_PRESENT" if incarnation(identity["pid"]) == identity["start_ticks"]
                else "DIFFERENT_INCARNATION")
    except FileNotFoundError:
        return "ABSENT"
    except (OSError, ValueError, IndexError):
        return "UNAVAILABLE"


class ScopedObservation:
    def __init__(self, path, directory_fd, directory_id, endpoint_id, process_fd,
                 identity, occurrence, phase, readiness, started):
        self._path = path
        self._dir = directory_fd
        self._directory_id = directory_id
        self._endpoint_id = endpoint_id
        self._process = process_fd
        self._identity = dict(identity)
        self._occurrence = occurrence
        self._phase = phase
        self._readiness = readiness
        self._started = started
        self._active = True

    def sample(self, timeout_seconds=0):
        """Observe; never cause exit. The caller owns retirement separately."""
        require(self._active, "OBSERVATION_CLOSED")
        require(type(timeout_seconds) is int and 0 <= timeout_seconds <= 30, "TIMEOUT_REFUSED")
        try:
            exited = process_exited(self._process, timeout_seconds)
        except (OSError, ValueError):
            raise ObservationError("PIDFD_OBSERVATION_UNAVAILABLE") from None
        record = process_record(self._identity)
        endpoint = socket_state(self._dir, self._endpoint_id)
        directory = path_state(self._path, self._directory_id)
        if not exited:
            classification = "EXIT_NOT_OBSERVED"
        elif record == "ORIGINAL_PRESENT":
            classification = "EXIT_OBSERVED_PROCESS_RECORD_PRESENT"
        elif record != "ABSENT" or endpoint != "ABSENT" or directory not in ("SAME_DIRECTORY", "ABSENT"):
            classification = "SCOPED_RETIREMENT_INCOMPLETE_OR_UNKNOWN"
        else:
            classification = "SCOPED_EXIT_AND_ENDPOINT_ABSENCE_REPORTED"
        identity_binding = hashlib.sha256(
            (self._occurrence + ":" + self._phase + ":" + str(self._identity["pid"]) +
             ":" + str(self._identity["start_ticks"])).encode("ascii")
        ).hexdigest()
        return {
            "schema": SCHEMA,
            "classification": classification,
            "occurrence_sha256": self._occurrence,
            "phase": self._phase,
            "process_binding_sha256": identity_binding,
            "qmp_peer_verified": True,
            "qmp_reported_running": self._readiness[0],
            "qmp_reported_kvm_enabled": self._readiness[1],
            "sample_started_monotonic_ns": self._started,
            "sample_finished_monotonic_ns": time.monotonic_ns(),
            "process_exit_observed": exited,
            "proc_record_state": record,
            "owned_endpoint_state": endpoint,
            "session_path_state": directory,
            "trusted_source_custody_attested": False,
            "native_guest_execution_verified": False,
            "native_kvm_effect_verified": False,
            "full_retirement_proven": False,
            "native_admission_inferred": False,
        }


@contextmanager
def observe_owned_session(session, identity, occurrence_sha256, phase):
    """Hold the same pidfd across the caller's separate lifecycle operations."""
    require(type(identity) is dict and set(identity) == {"pid", "start_ticks"} and
            type(identity["pid"]) is int and identity["pid"] > 1 and
            type(identity["start_ticks"]) is int and identity["start_ticks"] > 0,
            "PROCESS_BINDING_REFUSED")
    require(digest_ok(occurrence_sha256) and type(phase) is str and phase in PHASES,
            "OCCURRENCE_BINDING_REFUSED")
    identity = dict(identity)
    path = Path(session)
    try:
        directory_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise ObservationError("SESSION_DIRECTORY_UNAVAILABLE") from None
    observation = None
    try:
        info = os.fstat(directory_fd)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid() and
                not info.st_mode & 0o077, "SESSION_DIRECTORY_REFUSED")
        directory_id = inode(info)
        require(path_state(path, directory_id) == "SAME_DIRECTORY", "SESSION_DIRECTORY_DRIFT")
        try:
            endpoint = os.stat("qmp.sock", dir_fd=directory_fd, follow_symlinks=False)
        except OSError:
            raise ObservationError("SESSION_ENDPOINT_UNAVAILABLE") from None
        require(stat.S_ISSOCK(endpoint.st_mode) and endpoint.st_uid == os.geteuid(),
                "SESSION_ENDPOINT_REFUSED")
        endpoint_id = inode(endpoint)
        # Reuse the CRE peer/pidfd acquisition. Only QMP capabilities handshake
        # and two read-only queries; the independent observer has no quit path.
        try:
            with owned_process(identity) as process_fd:
                started = time.monotonic_ns()
                require(not process_exited(process_fd, 0), "PROCESS_ALREADY_EXITED")
                with owned_channel(path, identity) as qmp:
                    kvm = qmp.command("query-kvm")
                    status = qmp.command("query-status")
                require(type(kvm) is dict and type(status) is dict and
                        type(kvm.get("enabled")) is bool and type(status.get("running")) is bool,
                        "QMP_REPORT_SHAPE_REFUSED")
                require(path_state(path, directory_id) == "SAME_DIRECTORY" and
                        socket_state(directory_fd, endpoint_id) == "ORIGINAL_SOCKET_PRESENT" and
                        not process_exited(process_fd, 0), "SESSION_IDENTITY_DRIFT")
                observation = ScopedObservation(path, directory_fd, directory_id, endpoint_id,
                    process_fd, identity, occurrence_sha256, phase,
                    (status["running"], kvm["enabled"]), started)
                try:
                    yield observation
                finally:
                    observation._active = False
        except (OSError, ValueError, KeyError, IndexError) as exc:
            if isinstance(exc, ObservationError) or observation is not None:
                raise
            raise ObservationError("OWNED_QMP_OBSERVATION_REFUSED") from None
    finally:
        os.close(directory_fd)
