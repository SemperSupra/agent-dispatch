"""Offline synthetic/fail-closed EIP97 source census controls."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

import source_contract as s

def bundle(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path, data in files.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()

class SourceContractTests(unittest.TestCase):
    def setUp(self):
        self.hdr = b"#define EIP97_STATUS 0x200U\n#define EIP97_CTL (0x40)\n#define NOT_NUMERIC SOME_MACRO\n"
        self.plat = b"ioremap(base, size); request_irq(irq, handler, 0, name, ptr);\n"
        self.inputs = {"sources/eip97/eip97-regs.h": self.hdr,
                       "sources/eip97/eip97-platform.c": self.plat}

    def set_sources(self):
        return {name: (s.hash_bytes(data), len(data)) for name, data in self.inputs.items()}

    def test_selected_numeric_metadata_only(self):
        result = s.parse_header(self.hdr)
        self.assertEqual(result["macroDeclarations"], 3)
        names = [r["name"] for r in result["numericCandidates"]]
        self.assertEqual(names, ["EIP97_CTL", "EIP97_STATUS"])
        self.assertEqual([r["numericValue"] for r in result["numericCandidates"]], [64, 512])
        self.assertFalse(result["offsetSemanticsVerified"])
        self.assertNotIn("SOME_MACRO", json.dumps(result))

    def test_platform_is_bounded_counts_not_source(self):
        result = s.parse_platform(self.plat)
        self.assertEqual(result["ioremapReferences"], 1)
        self.assertEqual(result["irqRequests"], 1)
        self.assertFalse(result["sourceBinaryABIConfirmed"])
        self.assertNotIn("handler", json.dumps(result))

    def test_archive_checks_exact_source_bytes(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(s.SOURCES, self.set_sources(), clear=True):
            path = Path(tmp)/"sample.tar.gz"
            path.write_bytes(bundle(self.inputs))
            found, count = s.consume_members(path)
            self.assertEqual(count, 2)
            self.assertEqual(found, self.inputs)

    def test_mutated_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(s.SOURCES, self.set_sources(), clear=True):
            bad = dict(self.inputs)
            bad["sources/eip97/eip97-regs.h"] = b"x" + self.hdr[1:]
            path = Path(tmp)/"sample.tar.gz"
            path.write_bytes(bundle(bad))
            with self.assertRaisesRegex(s.Refusal, "HASH_MISMATCH"):
                s.consume_members(path)

    def test_missing_expected_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(s.SOURCES, self.set_sources(), clear=True):
            path = Path(tmp)/"sample.tar.gz"
            path.write_bytes(bundle({"sources/eip97/eip97-regs.h": self.hdr}))
            with self.assertRaisesRegex(s.Refusal, "EXPECTED_SOURCE_MISSING"):
                s.consume_members(path)

    def test_nonregular_file_rejected(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(s.SOURCES, self.set_sources(), clear=True):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tar:
                folder = tarfile.TarInfo("sources/eip97/eip97-regs.h")
                folder.type = tarfile.DIRTYPE
                tar.addfile(folder)
                file = tarfile.TarInfo("sources/eip97/eip97-platform.c")
                file.size = len(self.plat)
                tar.addfile(file, io.BytesIO(self.plat))
            path = Path(tmp)/"sample.tar.gz"
            path.write_bytes(buf.getvalue())
            with self.assertRaisesRegex(s.Refusal, "DUPLICATE_OR_NONREGULAR"):
                s.consume_members(path)

    def test_path_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"sample.tar.gz"
            path.write_bytes(bundle({"../../payload": b"x"}))
            with self.assertRaisesRegex(s.Refusal, "UNSAFE_MEMBER_PATH"):
                s.consume_members(path)

    def test_wrong_size_and_digest_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"sample.tar.gz"
            content = bundle(self.inputs)
            path.write_bytes(content)
            with self.assertRaisesRegex(s.Refusal, "ARCHIVE_SIZE"):
                s.inspect(path, "f"*40)
            with mock.patch.object(s, "SOURCE_SIZE", len(content)):
                with self.assertRaisesRegex(s.Refusal, "ARCHIVE_DIGEST"):
                    s.inspect(path, "f"*40)

    def test_bad_revision_rejected(self):
        with self.assertRaisesRegex(s.Refusal, "SOURCE_REVISION"):
            s.inspect(Path("does-not-exist"), "not-a-sha")

    def test_header_numeric_candidates_bound(self):
        data = b"".join(("#define EIP97_VALUE_%03d 0x%x\n" % (i, i)).encode() for i in range(260))
        parsed = s.parse_header(data)
        self.assertEqual(parsed["numericCandidateCount"], 260)
        self.assertEqual(len(parsed["numericCandidates"]), 256)
        self.assertTrue(parsed["candidateListTruncated"])

if __name__ == "__main__":
    unittest.main()
