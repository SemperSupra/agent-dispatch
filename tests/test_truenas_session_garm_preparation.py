"""Validate actual pinned public source and reject drift; never register a provider."""
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import truenas_session_garm_preparation as p
from truenas_session_manifest import SessionError


class PreparationTests(unittest.TestCase):
    def test_held_exact_provider_preparation(self):
        source=Path(os.environ["GARM_FOUNDRY_SOURCE"])
        target=ROOT/"config/truenas-rdte-targets.json"
        registry=ROOT/"config/truenas-capsule-providers.json"
        before=registry.read_bytes()
        r=p.prepare(source,target,registry)
        self.assertEqual(r["classification"],"PREPARED_NOT_ADMITTED")
        self.assertEqual(r["proposed_provider"]["id"],p.PROVIDER)
        self.assertIsNone(r["manifest_sha256"])
        self.assertIsNone(r["resource_budget"])
        self.assertFalse(r["control_bytes_reverified_in_this_step"])
        self.assertFalse(r["shared_provider_registered"])
        self.assertFalse(r["native_launch_authorized"])
        self.assertFalse(r["release_authority"])
        self.assertEqual(registry.read_bytes(),before)
        self.assertNotIn(p.PROVIDER,[row["id"] for row in json.loads(before)["providers"]])

    def test_wrong_source_and_registry_bytes_refuse(self):
        source=Path(os.environ["GARM_FOUNDRY_SOURCE"])
        target=ROOT/"config/truenas-rdte-targets.json"
        registry=ROOT/"config/truenas-capsule-providers.json"
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/p.SOURCE_DIR).mkdir(parents=True)
            for filename in p.SOURCE_BLOBS:
                shutil.copyfile(source/p.SOURCE_DIR/filename,root/p.SOURCE_DIR/filename)
            candidate=root/p.SOURCE_DIR/p.PROBE_FILE
            candidate.write_bytes(candidate.read_bytes()+b"\n")
            with self.assertRaises(SessionError): p.prepare(root,target,registry)
            altered=root/"registry.json";altered.write_bytes(registry.read_bytes()+b"\n")
            with self.assertRaises(SessionError): p.prepare(source,target,altered)
            altered=root/"target.json";altered.write_bytes(target.read_bytes()+b"\n")
            with self.assertRaises(SessionError): p.prepare(source,altered,registry)


if __name__=="__main__": unittest.main()
