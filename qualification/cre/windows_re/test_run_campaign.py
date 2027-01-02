"""Regression controls for the adapter's process counter interpretation."""
import unittest

from run_campaign import process_io_quality


class ProcessIOQualityTests(unittest.TestCase):
    def setUp(self):
        self.counters = dict.fromkeys((
            "read_operations", "write_operations", "other_operations",
            "read_bytes", "write_bytes", "other_bytes",
        ), "0")
        self.counters.update(available=True, error=0)

    def test_zero_counters_disagree_with_each_observed_effect(self):
        effects = (
            ({"removed": {"kind": "file"}}, {}, {}),
            ({}, {"created": {"kind": "file"}}, {}),
            ({}, {}, {"stdout": b"output"}),
            ({}, {}, {"stderr": b"diagnostic"}),
        )
        for before, after, streams in effects:
            with self.subTest(before=before, after=after, streams=streams):
                self.assertEqual(
                    process_io_quality(self.counters, before, after, streams),
                    "unqualified_zero_counters_despite_observed_effects",
                )

    def test_numeric_counters_do_not_establish_attribution(self):
        self.assertEqual(
            process_io_quality(self.counters, {}, {}, {"stdout": b""}),
            "reported_not_independently_attributed",
        )
        self.assertEqual(
            process_io_quality(dict(self.counters, read_bytes="1"), {}, {}, {"stdout": b"x"}),
            "reported_not_independently_attributed",
        )

    def test_api_error_and_malformed_values_remain_unqualified(self):
        self.assertEqual(
            process_io_quality(dict(self.counters, error=5), {}, {}, {}),
            "api_unavailable",
        )
        self.assertEqual(
            process_io_quality(dict(self.counters, read_bytes=None), {}, {}, {}),
            "invalid_counter_receipt",
        )
