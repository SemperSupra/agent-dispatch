"""Synthetic, credential-free public metadata preflight qualification."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import public_metadata_preflight as m


class PublicMetadataPreflightTests(unittest.TestCase):
    def test_allowed_public_documentation(self):
        for body in (
            "Normal public link https://github.com/ExampleOrg/hello-world/pull/42",
            "A repository can be private without disclosing its coordinate.",
            "Sanitized markdown link [public](https://github.com/ExampleOrg/demo)",
            "Reference generic runner capability; no physical identity.",
        ):
            with self.subTest(body=body):
                self.assertEqual(m.verify("A normal title", body)["verdict"], "ALLOW")

    def test_denies_conventional_and_obfuscated_private_locators(self):
        owner = "ExampleOrg"
        suffix = "-" + "private"
        repository = owner + "/" + "fictional" + suffix
        cases = (
            repository,
            "https://github.com/" + repository + "/issues/10",
            "[a ref](https://github.com/" + repository + ")",
            repository.replace("/", "%2F"),
            repository.replace("/", "&#47;"),
            repository.replace("/", "\\"),
            repository.replace("/", "／"),
            repository.replace("/", "\u2215"),
            repository.replace("/", "\u2044"),
            repository.replace("/", "\u29f8"),
            repository.replace("-", "\u2010"),
            repository.replace("-", "\u2011"),
            repository.replace("-", "\u2013"),
            repository.replace("-", "\u2212"),
            repository.replace("/", "/\u200b"),
            repository.replace("/", "/") + "%2D" + "extra",
        )
        for value in cases:
            with self.subTest(value=value), self.assertRaisesRegex(m.MetadataDenied, "body-private-repository-locator"):
                m.verify("Public title", value)

    def test_denies_multiply_encoded_and_invisible_locator(self):
        private = "ExampleOrg/fictional" + "-private"
        deeply_encoded = private
        for _ in range(4):
            deeply_encoded = deeply_encoded.replace("%", "%25").replace("/", "%2F")
        for variant in (
            deeply_encoded,
            "ExampleOrg/fictional-" + "\u200e" + "private",
            "ExampleOrg/fictional-" + "\u2063" + "private",
            "ExampleOrg/fictional-pri" + "\ufe0f" + "vate",
            "ExampleOrg/fictional" + "\u00ad" + "-private",
        ):
            with self.subTest(case=variant.encode("ascii", "backslashreplace")):
                with self.assertRaisesRegex(m.MetadataDenied, "body-private-repository-locator"):
                    m.verify("Public title", variant)

    def test_denies_nonformat_invisible_marks_and_diagonal_slash(self):
        # Fictional coordinates only. These marks can be invisible in rendered
        # metadata but are not covered by the Unicode Cf category.
        for mark in ("\u034f", "\u180b", "\u180d", "\u115f", "\u1160",
                     "\u3164", "\u2800"):
            with self.subTest(mark=ascii(mark)):
                hidden = "ExampleOrg/fictional-pri" + mark + "vate"
                with self.assertRaisesRegex(m.MetadataDenied, "body-private-repository-locator"):
                    m.verify("Synthetic title", hidden)
        diagonal = "ExampleOrg\u2571fictional" + "-private"
        with self.assertRaisesRegex(m.MetadataDenied, "body-private-repository-locator"):
            m.verify("Synthetic title", diagonal)

    def test_denies_excessive_nested_encoding_without_echo(self):
        original = "ExampleOrg/fictional" + "-private"
        for _ in range(12):
            original = original.replace("%", "%25").replace("/", "%2F")
        with self.assertRaisesRegex(m.MetadataDenied, "excessive-nesting"):
            m.verify("Public title", original)

    def test_allows_multilingual_plain_metadata(self):
        for content in (
            "Öffentliche Dokumentation für Berlin",
            "เอกสารสาธารณะสำหรับระบบทดสอบ",
            "A public 👩\u200d💻 documentation-only change",
        ):
            with self.subTest(text=content):
                self.assertEqual(m.verify("A normal title", content)["verdict"], "ALLOW")

    def test_denies_key_header_without_echo(self):
        with self.assertRaisesRegex(m.MetadataDenied, "title-private-key-header"):
            m.verify("-----BEGIN " + "OPENSSH PRIVATE KEY-----", "")

    def test_rejects_nonstring_and_unbounded(self):
        for value in (None, {}, ["test"], "a" * 160_001):
            with self.subTest(v_type=type(value).__name__), self.assertRaises(m.MetadataDenied):
                m.verify("A", value)

    def test_cli_no_echo_and_authoritative_exit(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "candidate.json"
            p.write_text(json.dumps({"title": "public", "body": "ExampleOrg/sample" + "-private"}), encoding="utf-8")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = m.main(["--json-file", str(p)])
            out = stdout.getvalue()
            self.assertEqual(code, 2)
            self.assertNotIn("ExampleOrg", out)
            self.assertEqual(json.loads(out)["verdict"], "DENY")
            p.write_text(json.dumps({"title": "public", "body": "Hello"}), encoding="utf-8")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                code = m.main(["--json-file", str(p)])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(stdout.getvalue())["verdict"], "ALLOW")

    def test_missing_and_malformed_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "candidate.json"
            for raw in ('{"title":"A"}', '["A", "B"]', 'INVALID'):
                p.write_text(raw, encoding="utf-8")
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(m.main(["--json-file", str(p)]), 2)


if __name__ == "__main__":
    unittest.main()
