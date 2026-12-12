#!/usr/bin/env python3
import importlib.util
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

ROOT=pathlib.Path(__file__).resolve().parents[1]
SCRIPTS=ROOT/"scripts"
import sys
sys.path.insert(0,str(SCRIPTS))
import truenas_session_manifest as session
import truenas_single_capsule_adapter as adapter

TARGETS=ROOT/"config"/"truenas-rdte-targets.json"
PROVIDERS=ROOT/"config"/"truenas-capsule-providers.json"

EXPECTED={
 "litellm-t6":("litellm","litellm-truenas-t6-control","scripts/truenas_middleware_litellm_t6_probe.py"),
 "wow-sidecar-t6":("wow-sidecar","wow-sidecar-truenas-t6-control","scripts/truenas_middleware_wow_sidecar_t6_probe.py"),
 "garm-t6":("garm","garm-truenas-t6-control","scripts/truenas_middleware_garm_t6_probe.py"),
 "official-catalog-t6":("official-catalog","official-catalog-truenas-t6-control","scripts/truenas_middleware_official_catalog_t6_probe.py"),
 "foliorelay-t6":("foliorelay","foliorelay-t6-control","scripts/truenas_middleware_foliorelay_t6_probe.py"),
}

def manifest(provider):
    doc={
      "schema":"truenas-session/v1",
      "session_id":"tn-26-beta3-single-equivalence-001",
      "version":"26.0.0-BETA.3",
      "authority":{"repository":"SemperSupra/agent-dispatch-private","issue":480},
      "budget":{"guest_memory_mib":8192,"download_mib":1024,"timeout_minutes":30},
      "pool":{"name":"rdtepool","data_disks":2},
      "capsules":[{
        "schema":"truenas-capsule/v1","id":"equivalence-capsule-001",
        "kind":"official-catalog-control" if provider=="official-catalog-t6" else "foundry-product",
        "provider":provider,
        "authority":{"repository":"SemperSupra/truenas-app-foundry-private","issue":282},
        "exact":{"source_ref":"0123456789012345678901234567890123456789","artifact":"fixture"},
        "namespace":"rdte-equivalence-001","ports":[18080],
        "requirements":["apps","zfs-pool"],
        "resources":{"memory_mib":1024,"download_mib":256,"estimated_minutes":10},
        "phases":{"setup":True,"apply":True,"verify":True,"cleanup":True},
        "oracle":"existing product oracle unchanged",
        "receipt_contract":"existing-product-receipt/unchanged",
        "retry_policy":"read-only-reconcile","mutating":True,"cleanup_required":True,
        "dependencies":[]
      }]
    }
    doc["manifest_sha256"]=session.manifest_digest(doc)
    return doc

class SingleCapsuleEquivalenceTests(unittest.TestCase):
    def write(self,doc):
        f=tempfile.NamedTemporaryFile("w",suffix=".json",delete=False)
        with f:
            json.dump(doc,f,indent=2,sort_keys=True); f.write("\n")
        p=pathlib.Path(f.name)
        self.addCleanup(lambda:p.unlink(missing_ok=True))
        return p

    def test_every_existing_t6_provider_lowers_without_runtime_semantic_change(self):
        for provider,(selector,artifact,probe) in EXPECTED.items():
            with self.subTest(provider=provider):
                lowered=adapter.lower_single(self.write(manifest(provider)),TARGETS,PROVIDERS)
                self.assertEqual(lowered["existing_selector"],selector)
                self.assertEqual(lowered["control_artifact"],artifact)
                self.assertEqual(lowered["probe"],probe)
                self.assertFalse(lowered["runtime_semantics_changed"])
                self.assertEqual(lowered["manifest_sha256"],session.manifest_digest(manifest(provider)))

    def test_reread_manifest_drift_refused_even_when_rehashed(self):
        doc=manifest("foliorelay-t6")
        path=self.write(doc)
        changed=json.loads(json.dumps(doc))
        changed["capsules"][0]["namespace"]="rdte-changed"
        for rehash in (False,True):
            with self.subTest(rehash=rehash):
                if rehash:
                    changed["manifest_sha256"]=session.manifest_digest(changed)
                with mock.patch.object(adapter,"load_json",return_value=changed):
                    with self.assertRaisesRegex(session.SessionError,"changed after lowering validation"):
                        adapter.lower_single(path,TARGETS,PROVIDERS)

    def test_validator_receives_exact_owned_snapshot(self):
        registry=json.loads(PROVIDERS.read_text())
        provider_copy=self.write(registry)
        original=adapter.validate_manifest
        def observed(manifest_path,targets_path,provider_path):
            self.assertNotEqual(provider_path,provider_copy)
            self.assertEqual(provider_path.read_bytes(),provider_copy.read_bytes())
            self.assertEqual(provider_path.stat().st_mode & 0o777,0o600)
            return original(manifest_path,targets_path,provider_path)
        with mock.patch.object(adapter,"validate_manifest",side_effect=observed):
            lowered=adapter.lower_single(self.write(manifest("litellm-t6")),TARGETS,provider_copy)
        self.assertEqual(lowered["existing_selector"],"litellm")

    def test_provider_change_after_validation_refused(self):
        registry=json.loads(PROVIDERS.read_text())
        provider_copy=self.write(registry)
        original=adapter.validate_manifest
        def tampered(*args):
            result=original(*args)
            changed=json.loads(provider_copy.read_text())
            changed["providers"][0]["probe"]="scripts/unreviewed_probe.py"
            provider_copy.write_text(json.dumps(changed))
            return result
        with mock.patch.object(adapter,"validate_manifest",side_effect=tampered):
            with self.assertRaisesRegex(session.SessionError,"provider registry changed after validation"):
                adapter.lower_single(self.write(manifest("litellm-t6")),TARGETS,provider_copy)

    def test_provider_registry_replacement_after_validation_refused(self):
        provider_copy=self.write(json.loads(PROVIDERS.read_text()))
        original=adapter.validate_manifest
        def replaced(*args):
            result=original(*args)
            replacement=provider_copy.with_suffix(".replacement")
            replacement.write_bytes(provider_copy.read_bytes())
            replacement.replace(provider_copy)
            return result
        with mock.patch.object(adapter,"validate_manifest",side_effect=replaced):
            with self.assertRaisesRegex(session.SessionError,"provider registry changed after validation"):
                adapter.lower_single(self.write(manifest("litellm-t6")),TARGETS,provider_copy)

    def test_same_size_inplace_change_on_first_read_is_refused(self):
        registry=json.loads(PROVIDERS.read_text())
        provider_copy=self.write(registry)
        altered=json.loads(provider_copy.read_text())
        row=next(row for row in altered["providers"] if row["id"]=="litellm-t6")
        self.assertIn("litellm",row["probe"])
        row["probe"]=row["probe"].replace("litellm","malware")
        injected=(json.dumps(altered,indent=2,sort_keys=True)+"\\n").encode()
        self.assertEqual(len(injected),provider_copy.stat().st_size)
        original_read=pathlib.Path.read_bytes
        calls=[]
        def changed_before_read(path):
            if path==provider_copy and not calls:
                calls.append(True)
                path.write_bytes(injected)
            return original_read(path)
        # R107 read changed content after lstat and the final check still
        # matched that same inode/length/new bytes: executable probe drift.
        with mock.patch.object(pathlib.Path,"read_bytes",changed_before_read):
            with self.assertRaisesRegex(session.SessionError,"provider registry changed"):
                adapter.lower_single(self.write(manifest("litellm-t6")),TARGETS,provider_copy)
        self.assertEqual(calls,[True])

    def test_inode_swap_between_lstat_and_open_is_refused(self):
        provider_copy=self.write(json.loads(PROVIDERS.read_text()))
        alternate=self.write(json.loads(PROVIDERS.read_text()))
        native_open=os.open
        swapped=[]
        def replace_at_open(path,flags,*args,**kwargs):
            if pathlib.Path(path)==provider_copy and not swapped:
                swapped.append(True)
                saved=provider_copy.with_suffix(".original")
                provider_copy.replace(saved)
                alternate.replace(provider_copy)
                try:
                    descriptor=native_open(path,flags,*args,**kwargs)
                finally:
                    provider_copy.unlink(missing_ok=True)
                    saved.replace(provider_copy)
                return descriptor
            return native_open(path,flags,*args,**kwargs)
        with mock.patch.object(adapter.os,"open",side_effect=replace_at_open):
            with self.assertRaisesRegex(session.SessionError,"provider registry changed before opening"):
                adapter.lower_single(self.write(manifest("litellm-t6")),TARGETS,provider_copy)
        self.assertEqual(swapped,[True])

    def test_provider_registry_alias_refused(self):
        original=self.write(json.loads(PROVIDERS.read_text()))
        for kind in ("symlink","hardlink"):
            link=original.with_name(original.name+"."+kind)
            self.addCleanup(lambda link=link:link.unlink(missing_ok=True))
            if kind=="symlink":
                link.symlink_to(original)
            else:
                os.link(original,link)
            with self.subTest(kind=kind):
                with self.assertRaisesRegex(session.SessionError,"unsafe capsule provider registry file"):
                    adapter.lower_single(self.write(manifest("litellm-t6")),TARGETS,link)
            link.unlink()

    def test_provider_registry_oversize_refused(self):
        registry=self.write(json.loads(PROVIDERS.read_text()))
        registry.write_bytes(registry.read_bytes()+b" "*(65537-registry.stat().st_size))
        with self.assertRaisesRegex(session.SessionError,"unsafe capsule provider registry file"):
            adapter.lower_single(self.write(manifest("litellm-t6")),TARGETS,registry)

    def test_second_reader_refuses_duplicate_provider(self):
        doc=json.loads(PROVIDERS.read_text())
        doc["providers"].append(dict(doc["providers"][0]))
        with self.assertRaisesRegex(session.SessionError,"duplicate capsule provider"):
            adapter.provider_map(PROVIDERS,snapshot=doc)

    def test_multi_capsule_manifest_is_rejected_by_equivalence_adapter(self):
        doc=manifest("foliorelay-t6")
        second=json.loads(json.dumps(doc["capsules"][0]))
        second["id"]="equivalence-capsule-002"
        second["namespace"]="rdte-equivalence-002"
        second["ports"]=[18081]
        doc["capsules"].append(second)
        doc["manifest_sha256"]=session.manifest_digest(doc)
        with self.assertRaisesRegex(session.SessionError,"exactly one capsule"):
            adapter.lower_single(self.write(doc),TARGETS,PROVIDERS)

if __name__=="__main__":
    unittest.main()
