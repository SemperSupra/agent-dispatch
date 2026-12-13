import io
import stat
import unittest
from unittest.mock import patch
import warnings
import zipfile

import payload_zip_contract as contract


BASE = ["python/python.exe", "python/python312._pth", "api/run_smoke.py", "packages/example.py"]


def check(names=BASE, extra=()):
    stream = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(stream, "w") as output:
            for name in list(names) + list(extra):
                output.writestr(name, b"synthetic")
    with zipfile.ZipFile(stream) as archive:
        return contract.validate_payload_zip(archive)


class PayloadZipTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(check(), {"file_count": 4, "expanded_bytes": 36})

    def test_unsafe_paths(self):
        for name in ("/api/absolute", "api/../escape", "api/a\\b", "api/file:stream",
                     "api/CON.txt", "api/COM1.log", "api/LPT9", "api/NUL .txt",
                     "api/trailing.", "api/trailing ", "api//gap", "api/é.txt",
                     "api/<bad>", "api/dir/", "other/file", "api/./file"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                check(extra=(name,))

    def test_case_collisions_and_file_directory_collision(self):
        for names in (("api/Run_Smoke.py",), ("packages/A/x", "packages/a/y"),
                      ("api/new", "api/new/child"), ("api/new/child", "api/new"),
                      ("api/run_smoke.py",)):
            with self.subTest(names=names), self.assertRaises(ValueError):
                check(extra=names)

    def test_symlink_and_special_files(self):
        for file_type in (stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR):
            member = zipfile.ZipInfo("packages/special")
            member.create_system = 3
            member.external_attr = (file_type | 0o777) << 16
            with self.subTest(file_type=file_type), self.assertRaisesRegex(ValueError, "ZIP_MEMBER_NOT_REGULAR_FILE"):
                check(extra=(member,))

    def test_size_and_count_bounds(self):
        with patch.object(contract, "MAX_EXPANDED_BYTES", 35):
            with self.assertRaisesRegex(ValueError, "ZIP_EXPANDED_SIZE_LIMIT"):
                check()
        with patch.object(contract, "MAX_FILES", 3):
            with self.assertRaisesRegex(ValueError, "ZIP_MEMBER_COUNT_INVALID"):
                check()

    def test_required_paths(self):
        for missing in BASE:
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, "ZIP_REQUIRED_PAYLOAD_MISSING"):
                check([name for name in BASE if name != missing])


if __name__ == "__main__":
    unittest.main()
