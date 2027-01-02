"""Fail-closed synthetic receipt tests; no QEMU, vendor target or debugger required."""
import unittest

from scripts import cre_mips_gdb_vantage as witness

GOOD = "CRE_ENTRY=0x1000\nCRE_GUARD=0x1100\nCRE_ARG=1\n"


class SourceDerivedVantageTests(unittest.TestCase):
    def test_exact_static_dynamic_site(self):
        result = witness.parse_transcript(GOOD, 0x1000, 0x1100)
        self.assertTrue(result["entryMatchesStatic"])
        self.assertTrue(result["guardedEntryMatchesStatic"])
        self.assertTrue(result["initialRegisterMatchesSource"])

    def test_duplicate_entry_rejected(self):
        with self.assertRaises(witness.Refusal):
            witness.parse_transcript(GOOD + "CRE_ENTRY=0x1000\n", 0x1000, 0x1100)

    def test_missing_site_rejected(self):
        with self.assertRaises(witness.Refusal):
            witness.parse_transcript("CRE_ENTRY=0x1000\nCRE_ARG=1\n", 0x1000, 0x1100)

    def test_wrong_entry_rejected(self):
        with self.assertRaises(witness.Refusal):
            witness.parse_transcript(GOOD, 0x1004, 0x1100)

    def test_wrong_function_rejected(self):
        with self.assertRaises(witness.Refusal):
            witness.parse_transcript(GOOD, 0x1000, 0x1104)

    def test_source_register_mismatch_rejected(self):
        with self.assertRaises(witness.Refusal):
            witness.parse_transcript(GOOD.replace("CRE_ARG=1", "CRE_ARG=0"), 0x1000, 0x1100)

    def test_contradictory_signal_rejected(self):
        with self.assertRaises(witness.Refusal):
            witness.parse_transcript(GOOD + "Program received signal SIGSEGV\n", 0x1000, 0x1100)

    def test_remote_failure_rejected(self):
        with self.assertRaises(witness.Refusal):
            witness.parse_transcript(GOOD + "Remote communication error\n", 0x1000, 0x1100)

    def test_oversize_rejected(self):
        with self.assertRaises(witness.Refusal):
            witness.parse_transcript(GOOD + "z" * 65536, 0x1000, 0x1100)

    def test_symbol_oracle(self):
        symbols = witness.symbols_from_nm("00400100 T _start\n00400200 T guarded\n")
        self.assertEqual(symbols, {"_start": 0x400100, "guarded": 0x400200})

    def test_duplicate_symbol_rejected(self):
        with self.assertRaises(witness.Refusal):
            witness.symbols_from_nm("00400100 T _start\n00400200 T guarded\n00400204 T guarded\n")

    def test_symbol_alias_rejected(self):
        with self.assertRaises(witness.Refusal):
            witness.symbols_from_nm("00400100 T _start\n00400100 T guarded\n")

    def test_wrong_symbol_class_rejected(self):
        with self.assertRaises(witness.Refusal):
            witness.symbols_from_nm("00400100 U _start\n00400200 T guarded\n")

    def test_missing_symbol_rejected(self):
        with self.assertRaises(witness.Refusal):
            witness.symbols_from_nm("00400100 T _start\n")

    def test_no_original_target_in_source(self):
        self.assertNotIn("FRITZ.Box", witness.SOURCE)
        self.assertIn("syscall", witness.SOURCE)
        self.assertIn("guarded:", witness.SOURCE)


if __name__ == "__main__":
    unittest.main()
