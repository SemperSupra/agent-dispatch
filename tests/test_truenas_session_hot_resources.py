#!/usr/bin/env python3
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import truenas_session_hot_resources as res
from truenas_session_manifest import SessionError


class HotResourceTests(unittest.TestCase):
    def test_available_memory_is_not_total_or_free_memory(self):
        sample = "MemTotal: 16384000 kB\nMemFree: 100 kB\nMemAvailable: 8192 kB\n"
        self.assertEqual(res.available_mem_bytes(sample), 8192 * 1024)

    def test_ambiguous_or_malformed_host_memory_is_refused(self):
        for text in ("MemTotal: 100 kB", "MemAvailable: 100 B",
                     "MemAvailable: 1 kB\nMemAvailable: 2 kB",
                     "MemAvailable: -1 kB"):
            with self.subTest(text=text), self.assertRaises(SessionError):
                res.available_mem_bytes(text)

    def test_actual_host_sample_is_not_launch_admission(self):
        with tempfile.TemporaryDirectory() as td:
            sample = res.host_sample(pathlib.Path(td))
        self.assertGreater(sample["host_available_memory_bytes"], 0)
        self.assertGreater(sample["state_filesystem_free_bytes"], 0)
        self.assertFalse(sample["native_guest_running_observed"])
        self.assertFalse(sample["cgroup_limit_observed"])
        self.assertFalse(sample["resource_admission_inferred"])

    def test_guest_projection_is_minimized(self):
        result = res.project_guest_memory({"memory": {
            "physical_memory_total": 8192, "physical_memory_available": 2048,
            "arc_available_memory": 99999}, "unrelated": "not-retained"}, 8192)
        self.assertEqual(result["guest_available_memory_bytes"], 2048)
        self.assertNotIn("arc_available_memory", result)
        self.assertFalse(result["event_identity_and_freshness_proven"])
        self.assertFalse(result["resource_admission_inferred"])

    def test_missing_default_or_impossible_guest_memory_refused(self):
        for memory in ({}, {"physical_memory_total": 0, "physical_memory_available": 0},
                       {"physical_memory_total": 8192, "physical_memory_available": True},
                       {"physical_memory_total": 8192, "physical_memory_available": -1},
                       {"physical_memory_total": 8192, "physical_memory_available": 8193},
                       {"physical_memory_total": 4096, "physical_memory_available": 2048}):
            with self.subTest(memory=memory), self.assertRaises(SessionError):
                res.project_guest_memory({"memory": memory}, 8192)

    def test_zero_available_is_recorded_not_admitted(self):
        result = res.project_guest_memory({"memory": {
            "physical_memory_total": 8192, "physical_memory_available": 0}}, 8192)
        self.assertEqual(result["guest_available_memory_bytes"], 0)
        self.assertFalse(result["resource_admission_inferred"])


if __name__ == "__main__":
    unittest.main()
