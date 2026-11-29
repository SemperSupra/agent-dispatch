"""WinBot #110 bounded desktop-control *state machine* (experimental).

This module models epochs, leases and STOP_NOW cancellation. It is NOT an
identity provider. Only a separately attested, OS-protected local Windows
observer/consent issuer may call the trusted_* methods. Python method calls
are NOT a security boundary; remote HTTP must not be wired to those methods.
The API request-edge interlock remains fail closed until native validation.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from math import isfinite
from threading import Event, RLock
from time import monotonic
from typing import Callable, Optional


class ControlDenied(PermissionError):
    pass


@dataclass(frozen=True)
class DesktopIdentity:
    session_id: str
    generation: str


@dataclass(frozen=True)
class ControlLease:
    actor_id: str
    desktop: DesktopIdentity
    epoch: int
    lease_id: str
    expires_at: float


@dataclass(eq=False)
class ActionTicket:
    lease: ControlLease
    stop: Event = field(default_factory=Event)


class DesktopEpochCore:
    """Reference transition oracle, not the actual Windows authority boundary."""

    def __init__(self, clock: Callable[[], float] = monotonic):
        self._clock = clock
        self._lock = RLock()
        self._desktop: Optional[DesktopIdentity] = None
        self._epoch = 0
        self._lease: Optional[ControlLease] = None
        self._tickets: set[ActionTicket] = set()
        self._stopped = True
        self._last_clock: Optional[float] = None

    def _now(self) -> float:
        """Fail closed if a clock fault would extend or bypass a lease."""
        try:
            value = self._clock()
            if type(value) not in (int, float) or not isfinite(value):
                raise ValueError("non-finite or untyped monotonic clock")
            now = float(value)
            if self._last_clock is not None and now < self._last_clock:
                raise ValueError("monotonic clock moved backwards")
        except (Exception) as exc:
            self._invalidate()
            raise ControlDenied("monotonic clock unavailable or invalid") from exc
        self._last_clock = now
        return now

    def _invalidate(self) -> None:
        self._epoch += 1
        self._lease = None
        self._stopped = True
        for ticket in self._tickets:
            ticket.stop.set()
        self._tickets.clear()

    def _expire_if_needed(self) -> None:
        # Called under the same lock as issuance and action admission.
        # The native issuer must also provide a deadline wakeup/heartbeat;
        # no local clock means no autonomous expiry notification.
        if self._lease is not None and self._now() >= self._lease.expires_at:
            self._invalidate()

    def trusted_observe_desktop(self, identity: DesktopIdentity, interactive: bool) -> None:
        """OS-local witness ONLY; every session replacement invalidates tickets."""
        with self._lock:
            if (not isinstance(identity, DesktopIdentity)
                    or type(identity.session_id) is not str
                    or not identity.session_id.strip()
                    or type(identity.generation) is not str
                    or not identity.generation.strip()
                    or type(interactive) is not bool):
                self._invalidate()
                self._desktop = None
                raise ControlDenied("invalid typed desktop observation")
            if identity != self._desktop or not interactive:
                self._invalidate()
            self._desktop = identity if interactive else None

    def trusted_grant_from_human(self, actor_id: str, seconds: int) -> ControlLease:
        """ONLY OS-local human-acknowledged issuer; no API user_ack equivalence."""
        with self._lock:
            if (not self._desktop or type(actor_id) is not str
                    or not actor_id.strip() or type(seconds) is not int
                    or not (1 <= seconds <= 3600)):
                raise ControlDenied("invalid trusted grant")
            self._invalidate()
            # Do not enter an unstopped state until time and entropy are
            # valid; a failed source must leave no residual authority.
            try:
                now = self._now()
                nonce = secrets.token_urlsafe(24)
                if type(nonce) is not str or not nonce:
                    raise ValueError("invalid lease nonce")
                lease = ControlLease(
                    actor_id=actor_id, desktop=self._desktop, epoch=self._epoch,
                    lease_id=nonce, expires_at=now + seconds,
                )
                if not isfinite(lease.expires_at):
                    raise ValueError("invalid lease expiration")
            except Exception as exc:
                self._invalidate()
                raise ControlDenied("lease issuer time/entropy unavailable") from exc
            self._lease = lease
            self._stopped = False
            return lease

    def begin_action(self, actor_id: str, lease: ControlLease) -> ActionTicket:
        with self._lock:
            self._expire_if_needed()
            if (type(actor_id) is not str or not actor_id.strip()
                    or not isinstance(lease, ControlLease) or self._stopped
                    or self._desktop is None or self._lease is not lease
                    or lease.actor_id != actor_id
                    or lease.desktop != self._desktop
                    or lease.epoch != self._epoch
                    or self._now() >= lease.expires_at):
                raise ControlDenied("no current actor/session/epoch lease")
            ticket = ActionTicket(lease)
            self._tickets.add(ticket)
            return ticket

    def check_action(self, ticket: ActionTicket) -> None:
        with self._lock:
            self._expire_if_needed()
            if (not isinstance(ticket, ActionTicket) or ticket.stop.is_set()
                    or ticket not in self._tickets or self._stopped
                    or self._lease is not ticket.lease
                    or ticket.lease.epoch != self._epoch
                    or self._desktop != ticket.lease.desktop
                    or self._now() >= ticket.lease.expires_at):
                raise ControlDenied("action revoked, expired or unissued")

    def perform_fenced_step(self, ticket: ActionTicket, operation: Callable[[], object]) -> object:
        """Reference-only serialization of one *short* synchronous effect.

        This closes the Python check/dispatch interleaving in the model: a
        STOP_NOW or epoch change cannot occur between authorization and the
        callback while this lock is held. It DOES NOT provide timely STOP_NOW
        for a blocking callback, attest the callback's provenance, fence
        out-of-process/native injectors, or authorize a real desktop action.
        Only a future native issuer-owned sequencer may use this pattern.
        """
        with self._lock:
            if not callable(operation):
                raise ControlDenied("invalid fenced operation")
            self.check_action(ticket)
            try:
                result = operation()
            except BaseException as exc:
                # Native effects may have partially occurred; revoke the
                # lease and report unknown rather than claiming zero effect.
                self._invalidate()
                raise ControlDenied("FENCED_STEP_OUTCOME_UNKNOWN") from exc
            # A reentrant callback may have revoked this very ticket.
            # Never report continued authority after a nested STOP_NOW.
            self.check_action(ticket)
            return result

    def finish_action(self, ticket: ActionTicket) -> None:
        with self._lock:
            self._tickets.discard(ticket)
            ticket.stop.set()

    def trusted_stop_now(self) -> None:
        """OS-local STOP_NOW: invalidate epoch and signal in-flight actions."""
        with self._lock:
            self._invalidate()

    def trusted_human_activity(self) -> None:
        with self._lock:
            self._invalidate()

    def snapshot(self) -> dict:
        """Read-only observer, never exports grant/lease secrets."""
        with self._lock:
            self._expire_if_needed()
            return {
                "session_bound": self._desktop is not None,
                "epoch": self._epoch,
                "lease_active": bool(
                    not self._stopped and self._lease
                    and self._now() < self._lease.expires_at
                ),
                "in_flight": len(self._tickets),
                "stop_requested": self._stopped,
            }
