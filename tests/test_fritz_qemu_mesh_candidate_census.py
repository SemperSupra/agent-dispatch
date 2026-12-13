"""Synthetic-only tests; never download firmware or execute AVM binaries."""
from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/fritz_qemu_mesh_candidate_census.py"
SPEC = importlib.util.spec_from_file_location("public_mesh_census", SCRIPT)
audit = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(audit)


def fake_elf(machine=8, endian="big", klass=1):
    raw = bytearray(20)
    raw[:4] = b"\x7fELF"
    raw[4] = klass
    raw[5] = 2 if endian == "big" else 1
    raw[18:20] = machine.to_bytes(2, endian)
    return bytes(raw)


def write(root, relative, data):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


class CensusTests(unittest.TestCase):
    def test_exact_public_names_only(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            write(root, "sbin/meshd", fake_elf())
            write(root, "etc/meshd_config", b"text")
            write(root, "etc/notmeshd", fake_elf())
            got = audit.candidate_census(root)
            self.assertEqual(got["matchedRegularFiles"], 2)
            self.assertEqual(got["categories"]["meshDaemon"]["elf32BigEndianMips"], 1)
            self.assertEqual(got["categories"]["meshConfigurationHelper"]["notElf"], 1)
            self.assertTrue(got["nameMatchIsNotExecutionProof"])

    def test_wrong_endian_is_not_promoted(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            write(root, "usr/bin/meshd", fake_elf(endian="little"))
            got = audit.candidate_census(root)
            self.assertEqual(got["categories"]["meshDaemon"]["elf32BigEndianMips"], 0)
            self.assertEqual(got["categories"]["meshDaemon"]["otherElf"], 1)

    def test_non_mips_is_not_promoted(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            write(root, "sbin/meshd", fake_elf(machine=40))
            got = audit.candidate_census(root)
            self.assertEqual(got["categories"]["meshDaemon"]["otherElf"], 1)

    def test_invalid_elf_is_not_promoted(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            write(root, "sbin/meshd", b"\x7fELF")
            self.assertEqual(audit.candidate_census(root)["categories"]["meshDaemon"]["notElf"], 1)

    def test_symlink_not_followed(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            write(root, "sbin/source", fake_elf())
            (root / "sbin/meshd").symlink_to("source")
            self.assertEqual(audit.candidate_census(root)["matchedRegularFiles"], 0)

    def test_over_budget_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for i in range(audit.MAX_MATCHES + 1):
                write(root, f"dir{i}/meshd", fake_elf())
            with self.assertRaisesRegex(ValueError, "budget"):
                audit.candidate_census(root)

    def test_no_recovered_filename_in_report(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            write(root, "secret-sensitive-name/meshd", fake_elf())
            output = json.dumps(audit.candidate_census(root), sort_keys=True)
            self.assertNotIn("secret-sensitive-name", output)
            self.assertNotIn("/sbin/", output)

    def test_read_only_probe_two_modes(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "root"
            write(root, "usr/sbin/meshd", fake_elf())
            args = argparse.Namespace(work_dir=str(Path(d) / "work"),
                firmware_url=audit.PUBLIC_INPUTS["official-vendor"], expected_size=audit.EXPECTED_BYTES,
                expected_sha256=audit.EXPECTED_SHA256, source_class="official-vendor", mode="census")
            named = (root / "bin/true", [], {"machineName": "MIPS"})
            observed = {"bytes": audit.EXPECTED_BYTES, "sha256": audit.EXPECTED_SHA256}
            with mock.patch.object(audit.base, "download_exact", return_value=observed), \
                 mock.patch.object(audit.base, "extract_outer", return_value=[]), \
                 mock.patch.object(audit.base, "extract_squashfs_roots", return_value=[root]), \
                 mock.patch.object(audit.base, "select_harmless_candidate", return_value=named), \
                 mock.patch.object(audit.base, "normalize_guest_absolute_symlinks", return_value={}), \
                 mock.patch.object(audit.base, "execute_candidate", return_value={
                     "qemu": "qemu-mips-static", "oracleSatisfied": True,
                     "selectedCpuModel": "24KEc", "exitCode": 0, "attempts": [{}],
                 }) as execution:
                census = audit.run_probe(args)
                self.assertTrue(census["oracleSatisfied"])
                self.assertEqual(census["target"]["sourceClass"],"official-vendor")
                self.assertFalse(census["target"]["acceptedForProductSource"])
                self.assertFalse(census["safety"]["originalMeshDaemonExecuted"])
                execution.assert_not_called()
                args.mode = "qemu-control"
                control = audit.run_probe(args)
                self.assertTrue(control["qemuControl"]["oracleSatisfied"])
                self.assertEqual(control["qemuControl"]["emulator"], "qemu-mips-static")
                self.assertIsNone(control["candidates"])
                self.assertFalse(control["safety"]["nativeMeshMembershipInferred"])

    def test_exact_historical_class_requires_explicit_pinned_url(self):
        for name,url in audit.PUBLIC_INPUTS.items():
            args=argparse.Namespace(source_class=name,firmware_url=url,
                expected_size=audit.EXPECTED_BYTES,expected_sha256=audit.EXPECTED_SHA256)
            audit.source_binding(args)
            args.firmware_url=audit.PUBLIC_INPUTS["historical-exact-candidate"
                if name=="official-vendor" else "official-vendor"]
            with self.assertRaisesRegex(ValueError,"unadmitted"):
                audit.source_binding(args)

    def test_wrong_version_and_hash_refused_before_acquisition(self):
        args=argparse.Namespace(source_class="historical-exact-candidate",
             firmware_url=audit.PUBLIC_INPUTS["historical-exact-candidate"],
             expected_size=audit.EXPECTED_BYTES,
             expected_sha256=audit.EXPECTED_SHA256)
        with mock.patch.object(audit.base,"download_exact") as download:
            args.expected_size+=1
            with self.assertRaisesRegex(ValueError,"unadmitted"):
                audit.run_probe(args)
            args.expected_size-=1
            args.expected_sha256="0"*64
            with self.assertRaisesRegex(ValueError,"unadmitted"):
                audit.run_probe(args)
            download.assert_not_called()

    def test_digest_mismatch_refused(self):
        with tempfile.TemporaryDirectory() as d:
            args = argparse.Namespace(work_dir=d,firmware_url=audit.PUBLIC_INPUTS["official-vendor"],
                  expected_size=audit.EXPECTED_BYTES,expected_sha256=audit.EXPECTED_SHA256,
                  source_class="official-vendor",mode="census")
            with mock.patch.object(audit.base,"download_exact",
                                   return_value={"bytes":audit.EXPECTED_BYTES,"sha256":"b"*64}), \
                 mock.patch.object(audit.base,"extract_outer",return_value=[]), \
                 mock.patch.object(audit.base,"extract_squashfs_roots",return_value=[Path(d)]):
                with self.assertRaisesRegex(ValueError, "identity"):
                    audit.run_probe(args)

    def test_secret_exception_message_never_emitted(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/"receipt.json"
            with mock.patch.object(audit.base,"download_exact",
                                   side_effect=ValueError("private-secret-value")):
                rc=audit.main(["--mode","census","--source-class","official-vendor",
                         "--firmware-url",audit.PUBLIC_INPUTS["official-vendor"],
                         "--expected-size",str(audit.EXPECTED_BYTES),
                         "--expected-sha256",audit.EXPECTED_SHA256,
                         "--work-dir",str(Path(d)/"work"),"--receipt",str(out)])
            self.assertEqual(rc,3)
            serialized=out.read_text()
            self.assertNotIn("private-secret-value",serialized)
            self.assertEqual(json.loads(serialized)["claimCeiling"],"NONE")


if __name__=="__main__":
    unittest.main()
