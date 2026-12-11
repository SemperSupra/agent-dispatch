import copy
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "scripts"))
import truenas_session_vm_inventory as vm


class VMInventoryTests(unittest.TestCase):
    def setUp(self):
        self.data = {"system.version": vm.VERSION, "system.host_id": "synthetic-host",
                     "system.info": {"boottime": 10, "serial": "not-retained"},
                     "pool.query": [{"name": vm.POOL, "guid": "123", "status": "ONLINE", "healthy": True}],
                     "vm.query": [], "vm.device.query": [],
                     "pool.dataset.query": [{"id": vm.POOL}, {"id": vm.POOL + "/existing"}],
                     "filesystem.listdir": [{"name": "existing", "type": "DIRECTORY"}]}
        self.guest = vm.digest("synthetic-host")
        self.manifest = vm.digest("synthetic-manifest")
        self.calls = []

    def capture(self, tick):
        def call(method, params):
            self.calls.append(method)
            return copy.deepcopy(self.data[method])
        return vm.capture(call, self.guest, self.manifest, clock=lambda: tick)

    def test_clean_is_not_admission(self):
        base, before, after = self.capture(1), self.capture(2), self.capture(3)
        result = vm.compare(base, before, after)
        self.assertEqual(result["classification"], "VM_INVENTORY_CLEAN_NOT_ADMITTED")
        for k in ("native_launch_authorized", "platform_health_proven", "resource_guardrail_proven", "product_acceptance_inferred"):
            self.assertIs(result[k], False)
        self.assertEqual(set(self.calls), vm.METHODS)
        self.assertNotIn("synthetic-host", str(base))
        self.assertNotIn("not-retained", str(base))
        self.assertNotIn("existing", str(base))

    def test_residue_or_dirty_precondition(self):
        base = self.capture(1)
        for method in ("vm.query", "vm.device.query"):
            with self.subTest(method=method):
                self.data[method] = [{"id": 99, "secret": "not-retained"}]
                dirty = self.capture(2)
                self.assertNotIn("not-retained", str(dirty))
                self.assertEqual(vm.compare(base, base, dirty)["classification"], "SESSION_CONTAMINATED")
                self.data[method] = []
                self.assertEqual(vm.compare(base, dirty, self.capture(3))["classification"], "SESSION_CONTAMINATED")
                self.assertEqual(vm.compare(dirty, dirty, self.capture(3))["classification"], "SESSION_CONTAMINATED")

    def test_dataset_and_root_drift(self):
        base = self.capture(1)
        for method, row in (("pool.dataset.query", {"id": vm.POOL + "/new"}),
                            ("filesystem.listdir", {"name": "new", "type": "DIRECTORY"})):
            with self.subTest(method=method):
                self.data[method].append(row)
                self.assertEqual(vm.compare(base, base, self.capture(2))["classification"], "SESSION_CONTAMINATED")
                self.data[method].pop()
                original = self.data[method].pop()
                self.assertEqual(vm.compare(base, base, self.capture(2))["classification"], "SESSION_CONTAMINATED")
                self.data[method].append(original)
        self.data["filesystem.listdir"][0]["type"] = "FILE"
        self.assertEqual(vm.compare(base, base, self.capture(2))["classification"], "SESSION_CONTAMINATED")

    def test_identity_and_staleness(self):
        base, after = self.capture(1), self.capture(2)
        for key in ("guest_identity_sha256", "boot_identity_sha256", "manifest_sha256", "pool_identity_sha256"):
            with self.subTest(key=key):
                altered = dict(after, **{key: vm.digest("other")})
                self.assertEqual(vm.compare(base, base, altered)["classification"], "AUTHORITY_MISMATCH")
        self.assertEqual(vm.compare(base, base, base)["classification"], "AUTHORITY_MISMATCH")

    def test_unhealthy_pool(self):
        base = self.capture(1)
        self.data["pool.query"][0]["healthy"] = False
        self.assertEqual(vm.compare(base, base, self.capture(2))["classification"], "PLATFORM_UNHEALTHY")

    def test_wrong_version_and_host(self):
        for key, wrong in (("system.version", "TrueNAS-other"), ("system.host_id", "other")):
            with self.subTest(key=key):
                original = self.data[key]
                self.data[key] = wrong
                with self.assertRaises(ValueError):
                    self.capture(1)
                self.data[key] = original

    def test_incomplete_or_bounded_queries(self):
        for key in ("vm.query", "vm.device.query", "pool.dataset.query", "filesystem.listdir"):
            for bad in (None, {}, [None], [{}] * vm.MAX_ROWS):
                with self.subTest(key=key, bad_type=type(bad).__name__):
                    original = self.data[key]
                    self.data[key] = bad
                    with self.assertRaises(ValueError):
                        self.capture(1)
                    self.data[key] = original

    def test_missing_or_duplicate_inventory_identity(self):
        for method, field in (("pool.dataset.query", "id"), ("filesystem.listdir", "name")):
            with self.subTest(method=method):
                original = copy.deepcopy(self.data[method])
                self.data[method].append(copy.deepcopy(original[0]))
                with self.assertRaises(ValueError):
                    self.capture(1)
                self.data[method] = copy.deepcopy(original)
                del self.data[method][0][field]
                with self.assertRaises(ValueError):
                    self.capture(1)
                self.data[method] = original

    def test_malformed_snapshot_is_not_clean(self):
        base, after = self.capture(1), self.capture(2)
        for key, wrong in (("vm_count", False), ("vm_device_count", None), ("pool_healthy", "true"),
                           ("raw_rpc_retained", True), ("manifest_sha256", "wrong"), ("captured_monotonic_ns", -1)):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    vm.compare(base, base, dict(after, **{key: wrong}))

    def test_boot_changes_during_capture(self):
        def call(method, params):
            result = copy.deepcopy(self.data[method])
            if method == "system.info":
                self.data[method]["boottime"] += 1
            return result
        with self.assertRaisesRegex(ValueError, "changed during observation"):
            vm.capture(call, self.guest, self.manifest, clock=lambda: 1)


if __name__ == "__main__":
    unittest.main()
