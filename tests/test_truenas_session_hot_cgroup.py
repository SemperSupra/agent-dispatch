#!/usr/bin/env python3
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import truenas_session_hot_cgroup as cg
from truenas_session_manifest import SessionError


class CgroupHeadroomTests(unittest.TestCase):
    def group(self, root, name, maximum, current):
        path = root / name
        path.mkdir(parents=True)
        (path / "memory.max").write_text(str(maximum), encoding="ascii")
        (path / "memory.current").write_text(str(current), encoding="ascii")
        return path

    def test_tightest_ancestor_headroom_not_only_leaf_limit(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self.group(root, "parent", 10000, 9000)
            self.group(root, "parent/leaf", 8000, 1000)
            result = cg.hierarchy_headroom(root, pathlib.PurePosixPath("/parent/leaf"))
            self.assertEqual(result["cgroup_headroom_bytes"], 1000)
            self.assertEqual(result["bounded_ancestor_levels"], 2)

    def test_unlimited_leaf_with_limited_ancestor(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self.group(root, "parent", 5000, 3000)
            self.group(root, "parent/leaf", "max", 1000)
            result = cg.hierarchy_headroom(root, pathlib.PurePosixPath("/parent/leaf"))
            self.assertEqual(result["cgroup_headroom_bytes"], 2000)

    def test_over_limit_clamps_to_zero(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            self.group(root, "leaf", 10, 11)
            self.assertEqual(cg.hierarchy_headroom(root, pathlib.PurePosixPath("/leaf"))["cgroup_headroom_bytes"], 0)

    def test_missing_counter_not_assumed_unlimited(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            path = self.group(root, "leaf", "max", 1)
            (path / "memory.max").unlink()
            with self.assertRaisesRegex(SessionError, "not observable"):
                cg.hierarchy_headroom(root, pathlib.PurePosixPath("/leaf"))

    def test_mount_subtree_does_not_prove_full_ancestor_limits(self):
        cg.verify_mount("1 2 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw")
        with self.assertRaisesRegex(SessionError, "full unified"):
            cg.verify_mount("1 2 0:1 /hidden /sys/fs/cgroup rw - cgroup2 cgroup rw")

    def test_unified_path_requires_canonical_identity(self):
        self.assertEqual(str(cg.parse_cgroup_path("0::/runner/leaf\n")), "/runner/leaf")
        for value in ("0::/../foreign", "2:memory:/runner", "0::/one\n0::/two"):
            with self.subTest(value=value), self.assertRaises(SessionError):
                cg.parse_cgroup_path(value)

    def test_real_host_read_is_not_qemu_placement_proof(self):
        with tempfile.TemporaryDirectory() as td:
            result = cg.sample(pathlib.Path(td))
        self.assertFalse(result["qemu_cgroup_placement_proven"])
        self.assertFalse(result["resource_admission_inferred"])
        if result["cgroup_hierarchy_observed"]:
            self.assertLessEqual(result["effective_available_memory_bytes"], result["host_available_memory_bytes"])
        else:
            self.assertIsNone(result["effective_available_memory_bytes"])


if __name__ == "__main__":
    unittest.main()
