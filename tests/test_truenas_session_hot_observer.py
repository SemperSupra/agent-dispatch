#!/usr/bin/env python3
import copy
import pathlib
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import truenas_session_hot_observer as obs
from truenas_session_manifest import SessionError


class HotObserverTests(unittest.TestCase):
    def setUp(self):
        self.data = {
            "system.version": "TrueNAS-" + obs.VERSION,
            "system.host_id": "synthetic-guest-id",
            "system.info": {"boottime": {"$date": 123}, "physmem": 8 * 2**30, "system_serial": "not-retained"},
            "pool.query": [{"name": "rdtepool", "guid": "123", "status": "ONLINE", "healthy": True}],
            "docker.config": {"pool": "rdtepool"},
            "docker.status": {"status": "RUNNING"},
            "app.query": [],
            "pool.dataset.query": [{"id": "rdtepool"}, {"id": "rdtepool/ix-apps"}],
            "filesystem.listdir": [{"name": "ix-apps", "type": "DIRECTORY"}],
            "filesystem.statfs": {"fstype": "zfs", "dest": "/mnt/rdtepool",
                                  "avail_blocks": 2**20, "blocksize": 4096},
        }
        self.calls = []
        self.guest = obs.digest(self.data["system.host_id"])

    def collect(self, stamp):
        def call(method, params):
            self.calls.append((method, params))
            return copy.deepcopy(self.data[method])
        with mock.patch.object(obs.time, "monotonic_ns", return_value=stamp):
            return obs.collect(call, self.guest)

    def compare(self, baseline, after, before=None):
        return obs.compare(baseline, before or baseline, after, min_storage_bytes=2**30)

    def test_exact_minimized_read_only_observation(self):
        s = self.collect(10)
        self.assertEqual({name for name, _ in self.calls}, obs.METHODS)
        self.assertFalse(s["raw_rpc_retained"])
        self.assertNotIn("system_serial", str(s))
        self.assertNotIn("synthetic-guest-id", str(s))
        self.assertTrue(s["pool_healthy"])
        self.assertTrue(s["owned_dataset_absent"])
        self.assertEqual(s["guest_available_storage_bytes"], 4 * 2**30)

    def test_clean_is_not_admission_or_full_resource_proof(self):
        base, after = self.collect(10), self.collect(20)
        result = self.compare(base, after)
        self.assertEqual(result["classification"], "OBSERVATION_CLEAN_NOT_ADMITTED")
        self.assertFalse(result["native_launch_authorized"])
        self.assertFalse(result["resource_guardrail_proven"])
        self.assertFalse(result["product_acceptance_inferred"])

    def test_owned_app_residue(self):
        base = self.collect(10)
        self.data["app.query"] = [{"id": "rdte-t6-litellm", "state": "STOPPED"}]
        self.assertEqual(self.compare(base, self.collect(20))["classification"], "SESSION_CONTAMINATED")

    def test_dataset_child_residue(self):
        base = self.collect(10)
        self.data["pool.dataset.query"].append({"id": "rdtepool/litellm-t6/child"})
        result = self.compare(base, self.collect(20))
        self.assertEqual(result["classification"], "SESSION_CONTAMINATED")

    def test_foreign_dataset_removed(self):
        base = self.collect(10)
        self.data["pool.dataset.query"].pop()
        self.assertEqual(self.compare(base, self.collect(20))["classification"], "SESSION_CONTAMINATED")

    def test_root_directory_residue(self):
        base = self.collect(10)
        self.data["filesystem.listdir"].append({"name": "wow-sidecar-t6", "type": "DIRECTORY"})
        self.assertEqual(self.compare(base, self.collect(20))["classification"], "SESSION_CONTAMINATED")

    def test_dirty_before_not_cleansed_by_after(self):
        base = self.collect(10)
        self.data["app.query"] = [{"id": "unexpected", "state": "RUNNING"}]
        before = self.collect(15)
        self.data["app.query"] = []
        self.assertEqual(self.compare(base, self.collect(20), before)["classification"], "SESSION_CONTAMINATED")

    def test_changed_boot_or_pool_identity(self):
        base = self.collect(10)
        self.data["system.info"]["boottime"] = {"$date": 456}
        self.assertEqual(self.compare(base, self.collect(20))["classification"], "AUTHORITY_MISMATCH")
        self.data["system.info"]["boottime"] = {"$date": 123}
        self.data["pool.query"][0]["guid"] = "456"
        self.assertEqual(self.compare(base, self.collect(30))["classification"], "AUTHORITY_MISMATCH")

    def test_stale_after_observation(self):
        base = self.collect(10)
        self.assertEqual(self.compare(base, base)["classification"], "AUTHORITY_MISMATCH")

    def test_pool_and_apps_health_failures(self):
        base = self.collect(10)
        self.data["docker.status"]["status"] = "FAILED"
        self.assertEqual(self.compare(base, self.collect(20))["classification"], "PLATFORM_UNHEALTHY")
        self.data["docker.status"]["status"] = "RUNNING"
        self.data["pool.query"][0]["healthy"] = False
        self.assertEqual(self.compare(base, self.collect(30))["classification"], "PLATFORM_UNHEALTHY")

    def test_storage_floor_refusal(self):
        base = self.collect(10)
        self.data["filesystem.statfs"]["avail_blocks"] = 1
        self.assertEqual(self.compare(base, self.collect(20))["classification"], "RESOURCE_GUARDRAIL")

    def test_guest_identity_and_target_mismatch(self):
        self.data["system.host_id"] = "different"
        with self.assertRaisesRegex(SessionError, "guest identity mismatch"):
            self.collect(10)
        self.data["system.version"] = "different"
        with self.assertRaisesRegex(SessionError, "version mismatch"):
            self.collect(20)

    def test_malformed_inventory_and_missing_mount_refuse(self):
        self.data["pool.dataset.query"].append({"id": "rdtepool"})
        with self.assertRaisesRegex(SessionError, "duplicate dataset"):
            self.collect(10)
        self.data["pool.dataset.query"].pop()
        self.data["filesystem.statfs"]["dest"] = "/different"
        with self.assertRaisesRegex(SessionError, "mount identity"):
            self.collect(20)

    def test_nonloopback_cannot_be_supplied_and_invalid_port_refused(self):
        with mock.patch.object(obs, "WebSocket") as ws:
            with self.assertRaisesRegex(SessionError, "loopback binding"):
                obs.observe_guest(0, False, pathlib.Path("unused"), self.guest)
            ws.assert_not_called()


if __name__ == "__main__":
    unittest.main()
