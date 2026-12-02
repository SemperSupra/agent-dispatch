"""Run with ``python -m unittest discover -s qualification/cre_gpu_r75 -v``."""

from dataclasses import replace
from hashlib import sha256
import unittest

from check import Binding, Context, FIXTURE_SPAN, Receipt, Snapshot, check


ADMITTED = Binding("synthetic-run", "observe-1", 7, 2, 0x100008, FIXTURE_SPAN, "synthetic-ordinary-ram")
PAYLOAD = b'{"pdb_guest_physical":8192,"gpfifo_gpu_virtual":4294967296}'
CONTEXT = Context(8192, 4294967296)


def observed(binding=ADMITTED, payload=PAYLOAD, context=CONTEXT):
    span = payload.ljust(FIXTURE_SPAN, b" ")
    snapshot = Snapshot(binding, span, (b"left", b"rght"), (0, 0, 0), False)
    return Receipt(binding, True, True, True, True, snapshot, snapshot, True, "read-ok",
                   terminal_identity=binding, read_identity=binding, byte_count=len(span),
                   sha256=sha256(span).hexdigest(), context=context)


def without_read(receipt, outcome, identity=None, **changes):
    return replace(receipt, outcome=outcome, read_identity=identity,
                   byte_count=None, sha256=None, context=None, **changes)


class TestContextEvidence(unittest.TestCase):
    def test_two_fresh_contexts(self):
        self.assertEqual(check(ADMITTED, observed()), "OBSERVATION_MATCH")
        fresh = replace(ADMITTED, generation=3)
        payload = PAYLOAD.replace(b"4294967296", b"4294967304")
        self.assertEqual(check(fresh, observed(fresh, payload, Context(8192, 4294967304))),
                         "OBSERVATION_MATCH")

    def test_pre_read_refusals(self):
        valid = observed()
        for field in ("opt_in", "bound", "enabled", "ordinary_ram"):
            with self.subTest(field=field):
                self.assertEqual(check(ADMITTED, without_read(valid, "not-issued", **{field: False})),
                                 "PRE_READ_REFUSED")
        for field, value in (("generation", 1), ("channel", 8), ("run", "foreign-run"),
                             ("region", "foreign-object"), ("base", ADMITTED.base + 1),
                             ("length", FIXTURE_SPAN + 8)):
            with self.subTest(field=field):
                request = replace(ADMITTED, **{field: value})
                self.assertEqual(check(ADMITTED, without_read(valid, "not-issued", request=request)),
                                 "PRE_READ_REFUSED")
                self.assertEqual(check(ADMITTED, replace(valid, request=request)), "UNKNOWN")

    def test_transaction_failure_separate_from_shape_refusal(self):
        valid = observed()
        failed = without_read(valid, "issued-failed", ADMITTED)
        self.assertEqual(check(ADMITTED, failed), "TRANSACTION_FAILED")
        self.assertEqual(check(ADMITTED, replace(failed, byte_count=0)), "UNKNOWN")
        for payload in (b'{"pdb_guest_physical":true,"gpfifo_gpu_virtual":7}',
                        b'{"pdb_guest_physical":1,"pdb_guest_physical":2}',
                        b'{"pdb_guest_physical":-1,"gpfifo_gpu_virtual":7}'):
            with self.subTest(payload=payload):
                invalid = observed(payload=payload, context=None)
                self.assertEqual(check(ADMITTED, invalid), "SHAPE_REFUSED")
                self.assertEqual(check(ADMITTED, replace(invalid, context=CONTEXT)), "UNKNOWN")

    def test_missing_and_contradictory_evidence(self):
        valid = observed()
        for change in ({"terminal_ordered": None}, {"terminal_ordered": False}, {"before": None},
                       {"after": None}, {"read_identity": None}, {"byte_count": FIXTURE_SPAN - 1},
                       {"byte_count": float(FIXTURE_SPAN)},
                       {"sha256": "0" * 64}, {"context": Context(4294967296, 8192)}, {"opt_in": 1},
                       {"read_identity": replace(ADMITTED, channel=8)}, {"terminal_identity": None},
                       {"terminal_identity": replace(ADMITTED, operation="foreign-close")},
                       {"before": replace(valid.before, guards=None)}, {"context": {}}):
            with self.subTest(change=change):
                self.assertEqual(check(ADMITTED, replace(valid, **change)), "UNKNOWN")
        high = replace(valid.before, irq_sampled_high=True)
        self.assertEqual(check(ADMITTED, replace(valid, before=high, after=high)), "UNKNOWN")

    def test_observed_effect_is_not_hidden_by_missing_terminal(self):
        valid = observed()
        for change in ({"guards": (b"edit", b"rght")}, {"status": (1, 0, 0)},
                       {"irq_sampled_high": True}, {"span": b"?" + valid.after.span[1:]}):
            with self.subTest(change=change):
                after = replace(valid.after, **change)
                self.assertEqual(check(ADMITTED, replace(valid, after=after, terminal_ordered=None)),
                                 "UNEXPECTED_EFFECT")

    def test_equal_snapshots_from_different_operations_do_not_qualify(self):
        valid = observed()
        for field, value in (("operation", "observe-2"), ("run", "foreign-run"), ("generation", 1),
                             ("channel", 8), ("base", ADMITTED.base + 8), ("region", "foreign-ram")):
            foreign = replace(valid.before, binding=replace(ADMITTED, **{field: value}))
            for snapshots in ({"before": foreign}, {"after": foreign}, {"before": foreign, "after": foreign}):
                with self.subTest(field=field, samples=tuple(snapshots)):
                    self.assertEqual(check(ADMITTED, replace(valid, **snapshots)), "UNKNOWN")

    def test_equal_incomplete_readbacks_do_not_qualify(self):
        valid = observed()
        for change in ({"guards": (b"l", b"r")}, {"status": (0,)}, {"status": (0, -1, 0)}):
            both = replace(valid.before, **change)
            with self.subTest(change=change):
                self.assertEqual(check(ADMITTED, replace(valid, before=both, after=both)), "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
