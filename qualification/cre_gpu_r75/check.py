"""Offline acceptance checks for a synthetic R75 context observation."""

from dataclasses import dataclass
from hashlib import sha256
import json


FIXTURE_SPAN = 128
FIXTURE_ALIGNMENT = 8
FIXTURE_GUARD_BYTES = 4
FIXTURE_STATUS_WORDS = 3


@dataclass(frozen=True)
class Binding:
    run: str
    operation: str
    channel: int
    generation: int
    base: int
    length: int
    region: str


@dataclass(frozen=True)
class Snapshot:
    binding: Binding
    span: bytes
    guards: tuple[bytes, bytes]
    status: tuple[int, ...]
    irq_sampled_high: bool


@dataclass(frozen=True)
class Context:
    pdb_guest_physical: int
    gpfifo_gpu_virtual: int


@dataclass(frozen=True)
class Receipt:
    request: Binding
    opt_in: bool
    bound: bool
    enabled: bool
    ordinary_ram: bool
    before: Snapshot | None
    after: Snapshot | None
    terminal_ordered: bool | None
    outcome: str
    terminal_identity: Binding | None = None
    read_identity: Binding | None = None
    byte_count: int | None = None
    sha256: str | None = None
    context: Context | None = None


def _decode_fixture(raw: bytes) -> Context | None:
    """Interpret abstract fixture data. No address is dereferenced."""
    try:
        fields = json.loads(raw.decode("ascii"), object_pairs_hook=list)
    except (UnicodeError, ValueError):
        return None
    if not isinstance(fields, list) or len(fields) != 2 or any(
        not isinstance(pair, tuple) or len(pair) != 2 for pair in fields
    ):
        return None
    values = dict(fields)
    if set(values) != {"pdb_guest_physical", "gpfifo_gpu_virtual"}:
        return None
    if any(type(value) is not int or not 0 <= value < (1 << 64) for value in values.values()):
        return None
    return Context(**values)


def check(admitted: Binding, receipt: Receipt) -> str:
    """Check a retained fixture receipt against the independently admitted span."""
    if not _typed_binding(admitted) or not isinstance(receipt, Receipt) or not _typed_binding(receipt.request):
        return "UNKNOWN"
    if (admitted.length != FIXTURE_SPAN or admitted.base % FIXTURE_ALIGNMENT != 0
            or not 0 <= admitted.base <= (1 << 64) - admitted.length):
        return "UNKNOWN"
    if receipt.before is None or receipt.after is None:
        return "UNKNOWN"
    if not all(_valid_snapshot(snapshot, admitted) for snapshot in (receipt.before, receipt.after)):
        return "UNKNOWN"
    if receipt.before != receipt.after:
        return "UNEXPECTED_EFFECT"
    if (receipt.terminal_ordered is not True or not _typed_binding(receipt.terminal_identity)
            or receipt.terminal_identity != admitted or receipt.before.irq_sampled_high):
        return "UNKNOWN"

    gates = (receipt.opt_in, receipt.bound, receipt.enabled, receipt.ordinary_ram)
    if not all(type(value) is bool for value in gates):
        return "UNKNOWN"
    may_read = receipt.request == admitted and all(gates)
    if receipt.outcome == "not-issued":
        if may_read or any(value is not None for value in (
            receipt.read_identity, receipt.byte_count, receipt.sha256, receipt.context,
        )):
            return "UNKNOWN"
        return "PRE_READ_REFUSED"
    if not may_read or receipt.read_identity is None or not _typed_binding(receipt.read_identity):
        return "UNKNOWN"
    if receipt.read_identity != admitted:
        return "UNKNOWN"
    if receipt.outcome == "issued-failed":
        # A failed transaction establishes no reliable consumed bytes.
        if receipt.byte_count is not None or receipt.sha256 is not None or receipt.context is not None:
            return "UNKNOWN"
        return "TRANSACTION_FAILED"
    if (receipt.outcome != "read-ok" or type(receipt.byte_count) is not int
            or receipt.byte_count != admitted.length):
        return "UNKNOWN"
    if receipt.sha256 != sha256(receipt.before.span).hexdigest():
        return "UNKNOWN"
    decoded = _decode_fixture(receipt.before.span)
    if receipt.context is not None and (not isinstance(receipt.context, Context) or any(
        type(value) is not int for value in (receipt.context.pdb_guest_physical, receipt.context.gpfifo_gpu_virtual)
    )):
        return "UNKNOWN"
    if receipt.context != decoded:
        return "UNKNOWN"
    if decoded is None:
        return "SHAPE_REFUSED"
    return "OBSERVATION_MATCH"


def _typed_binding(binding: Binding | None) -> bool:
    return (
        isinstance(binding, Binding)
        and isinstance(binding.run, str) and bool(binding.run)
        and isinstance(binding.operation, str) and bool(binding.operation)
        and isinstance(binding.region, str) and bool(binding.region)
        and type(binding.channel) is int and binding.channel >= 0
        and type(binding.generation) is int and binding.generation >= 0
        and type(binding.length) is int and type(binding.base) is int
    )


def _valid_snapshot(snapshot: Snapshot, admitted: Binding) -> bool:
    return (
        isinstance(snapshot, Snapshot) and _typed_binding(snapshot.binding) and snapshot.binding == admitted
        and isinstance(snapshot.span, bytes) and len(snapshot.span) == admitted.length
        and isinstance(snapshot.guards, tuple) and len(snapshot.guards) == 2
        and all(isinstance(guard, bytes) and len(guard) == FIXTURE_GUARD_BYTES for guard in snapshot.guards)
        and isinstance(snapshot.status, tuple) and len(snapshot.status) == FIXTURE_STATUS_WORDS
        and all(type(value) is int and 0 <= value < (1 << 32) for value in snapshot.status)
        and type(snapshot.irq_sampled_high) is bool
    )
