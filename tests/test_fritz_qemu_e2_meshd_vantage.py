"""Synthetic-only source-safety and observation tests; no router or vendor bytes."""
from __future__ import annotations
import argparse
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

SCRIPT=Path(__file__).resolve().parents[1]/"scripts/fritz_qemu_e2_meshd_vantage.py"
SPEC=importlib.util.spec_from_file_location("mesh_vantage",SCRIPT)
mesh=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mesh)


def mips():
    raw=bytearray(20)
    raw[:4]=b"\x7fELF"
    raw[4]=1
    raw[5]=2
    raw[18:20]=(8).to_bytes(2,"big")
    return bytes(raw)


def write(root,rel,data):
    p=root/rel
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_bytes(data)
    return p


def args(work,mode="static"):
    return argparse.Namespace(
      source_class="historical-exact-candidate",
      firmware_url=mesh.census.PUBLIC_INPUTS["historical-exact-candidate"],
      expected_size=mesh.census.EXPECTED_BYTES,
      expected_sha256=mesh.census.EXPECTED_SHA256,
      work_dir=str(work),mode=mode)


class OriginalMeshVantageControls(unittest.TestCase):
    def test_exact_named_mips_candidate(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            p=write(root,"usr/sbin/meshd",mips())
            self.assertEqual(mesh.exact_candidate(root),p)

    def test_duplicate_candidate_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            write(root,"bin/meshd",mips())
            write(root,"usr/bin/meshd",mips())
            with self.assertRaisesRegex(ValueError,"cardinality"):
                mesh.exact_candidate(root)

    def test_wrong_abi_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            wrong=bytearray(mips());wrong[5]=1
            write(root,"bin/meshd",bytes(wrong))
            with self.assertRaisesRegex(ValueError,"ABI"):
                mesh.exact_candidate(root)

    def test_noncandidate_and_symlink_refused(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            write(root,"bin/other",mips())
            (root/"bin/meshd").symlink_to("other")
            with self.assertRaisesRegex(ValueError,"cardinality"):
                mesh.exact_candidate(root)

    def test_only_static_elf_counts_emitted(self):
        with tempfile.TemporaryDirectory() as d:
            p=write(Path(d),"bin/meshd",mips())
            outputs={
                "-l": "  INTERP    0 0 0 0\n  LOAD   0 0 0 0\n  LOAD   0 0 0 0\n",
                "-d": " 0x1 (NEEDED) Shared library: [secret-vendor-lib.so]\n"+
                      " 0x1 (NEEDED) Shared library: [libc.so]\n",
                "--dyn-syms": "   0: 000000 0 NOTYPE LOCAL DEFAULT UND secret\n"+
                              "   1: 000000 0 FUNC GLOBAL DEFAULT UND vendorprivate\n",
            }
            with mock.patch.object(mesh,"checked_readelf",side_effect=lambda p,f:outputs[f]):
                out=mesh.static_shape(p,Path(d))
            self.assertEqual(out["interpreterProgramHeaders"],1)
            self.assertEqual(out["loadProgramHeaders"],2)
            self.assertEqual(out["neededLibraryCount"],2)
            self.assertEqual(out["standardLibNamePresence"]["neededEntryCount"],2)
            self.assertEqual(out["standardLibNamePresence"]["notFoundInStandardLibDirs"],2)
            self.assertEqual(out["standardLibNamePresence"]["loaderSuccessfullyResolvedImports"],"NOT_PROVEN")
            self.assertEqual(out["undefinedDynamicSymbols"],2)
            self.assertNotIn("vendorprivate",json.dumps(out))
            self.assertNotIn("secret-vendor",json.dumps(out))

    def test_trace_counts_do_not_emit_arguments_or_offsets(self):
        trace=(b'1 openat(AT_FDCWD,"/private/secret-file",0)=3\n'
               b'1 socket(3,1,0)=4\n2 ioctl(4,9999,0xdeadbeef)=0\n'
               b'3 connect(4,"/secret/sock",20)=0\n')
        out=mesh.syscall_counts(trace)
        self.assertEqual(out["guestSyscallLinesObserved"],4)
        self.assertEqual(out["familyCounts"]["ipc"],2)
        self.assertEqual(out["familyCounts"]["control"],1)
        self.assertFalse(out["syscallArgumentsPublished"])
        self.assertNotIn("secret",json.dumps(out))
        self.assertNotIn("0xdeadbeef",json.dumps(out))
        self.assertEqual(out["lastGuestSyscallFamily"],"ipc")
        self.assertEqual(out["errnoClassCounts"]["ENOENT"],0)

    def test_standard_library_presence_name_only(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            write(root,"lib/libc.so",b"not a real library")
            out=mesh.standard_library_presence(
                " 0x1 (NEEDED) Shared library: [libc.so]\\n"
                " 0x1 (NEEDED) Shared library: [secret-vendor.so]\\n",root)
            self.assertEqual(out["neededEntryCount"],2)
            self.assertEqual(out["namePresentInStandardLibDirs"],1)
            self.assertEqual(out["notFoundInStandardLibDirs"],1)
            self.assertNotIn("secret",json.dumps(out))
            self.assertNotIn("libc.so",json.dumps(out))

    def test_termination_signal_and_errno_diagnostics(self):
        self.assertEqual(mesh.terminal_signal(-11),"SIGSEGV")
        self.assertEqual(mesh.terminal_signal(-4),"SIGILL")
        self.assertIsNone(mesh.terminal_signal(0))
        out=mesh.syscall_counts(
            b'1 openat(AT_FDCWD,"/private/secret",0) = -1 errno=2 (No such file)\\n'
            b'1 ioctl(9,88,0) = -1 errno=38 (Not implemented)\\n')
        self.assertEqual(out["errnoClassCounts"]["ENOENT"],1)
        self.assertEqual(out["errnoClassCounts"]["ENOSYS"],1)
        self.assertEqual(out["lastGuestSyscallFamily"],"control")
        self.assertNotIn("private",json.dumps(out))

    def test_admitted_source_static_probe_no_payload(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"root"
            write(root,"sbin/meshd",mips())
            with mock.patch.object(mesh.base,"download_exact",return_value={
                "bytes":mesh.census.EXPECTED_BYTES,"sha256":mesh.census.EXPECTED_SHA256}), \
                mock.patch.object(mesh.base,"extract_outer",return_value=[]), \
                mock.patch.object(mesh.base,"extract_squashfs_roots",return_value=[root]), \
                mock.patch.object(mesh,"static_shape",return_value={"neededLibraryCount":3}):
                out=mesh.run_probe(args(Path(d)/"work"))
            self.assertTrue(out["oracleSatisfied"])
            self.assertEqual(out["classification"],"ORIGINAL_MESHD_ELF_STRUCTURE_OBSERVED")
            self.assertFalse(out["nativeMeshServiceReady"])
            self.assertEqual(out["static"]["neededLibraryCount"],3)
            self.assertFalse(out["target"]["acceptedForProductSource"])

    def test_isolated_runtime_observation_is_not_service_acceptance(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)/"root"
            write(root,"sbin/meshd",mips())
            def fake_namespace(argv,**kwargs):
                n=Path(argv[argv.index("--namespace-result")+1])
                n.write_text(json.dumps({
                    "namespaceOnlyLoopback":True,"namespaceNoDefaultRoute":True,
                    "guestSyscallsObserved":True,"guestSyscallSummary":{
                        "guestSyscallLinesObserved":3}}))
                return mock.Mock(returncode=0)
            with mock.patch.object(mesh.base,"download_exact",return_value={
                "bytes":mesh.census.EXPECTED_BYTES,"sha256":mesh.census.EXPECTED_SHA256}), \
                mock.patch.object(mesh.base,"extract_outer",return_value=[]), \
                mock.patch.object(mesh.base,"extract_squashfs_roots",return_value=[root]), \
                mock.patch.object(mesh.base,"normalize_guest_absolute_symlinks",return_value={}), \
                mock.patch.object(mesh.r1,"prepare_qemu_in_root",return_value=None), \
                mock.patch.object(mesh.subprocess,"run",side_effect=fake_namespace):
                out=mesh.run_probe(args(Path(d)/"work",mode="entry"))
            self.assertEqual(out["classification"],"ORIGINAL_MESHD_ISOLATED_GUEST_SYSCALL_OBSERVED")
            self.assertFalse(out["nativeMeshServiceReady"])
            self.assertFalse(out["nativeMeshProtocolRecovered"])
            self.assertFalse(out["safety"]["externalRouterContact"])

    def test_unrecognized_errno_never_exposes_guest_text(self):
        out=mesh.syscall_counts(
            b'9 openat(1,"/private/vendor-key",0) = -1 errno=999 (custom)\\n')
        self.assertEqual(out["guestSyscallLinesObserved"],1)
        self.assertTrue(all(v==0 for v in out["errnoClassCounts"].values()))
        self.assertNotIn("vendor-key",json.dumps(out))

    def test_wrong_source_class_fails_before_download(self):
        with tempfile.TemporaryDirectory() as d:
            a=args(Path(d))
            a.source_class="official-vendor"
            with mock.patch.object(mesh.base,"download_exact") as download:
                with self.assertRaisesRegex(ValueError,"class"):
                    mesh.run_probe(a)
                download.assert_not_called()

    def test_source_error_has_no_sensitive_text(self):
        with tempfile.TemporaryDirectory() as d:
            r=Path(d)/"evidence.json"
            with mock.patch.object(mesh.base,"download_exact",
                    side_effect=ValueError("private-SID-should-not-leak")):
                rc=mesh.main(["--source-class","historical-exact-candidate",
                    "--mode","static","--firmware-url",
                    mesh.census.PUBLIC_INPUTS["historical-exact-candidate"],
                    "--expected-size",str(mesh.census.EXPECTED_BYTES),
                    "--expected-sha256",mesh.census.EXPECTED_SHA256,
                    "--work-dir",str(Path(d)/"work"),"--receipt",str(r)])
            self.assertEqual(rc,3)
            self.assertNotIn("private-SID",r.read_text())
            self.assertEqual(json.loads(r.read_text())["claimCeiling"],"NONE")


if __name__=="__main__":
    unittest.main()
