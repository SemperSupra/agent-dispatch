"""Independent Ghidra export reducer tests. Synthetic inputs only."""
import copy
import unittest

from scripts import cre_mips_ghidra_oracle as m

BASE = 0x400000
ENTRY = BASE + 0x100
SIZE = 0x40


def valid():
    return {
        "schema": "ghidra-function-ranges/v1",
        "image_base": str(BASE),
        "executable_format": "Executable and Linking Format (ELF)",
        "functions": [
            {"name": "guarded", "entry": str(ENTRY),
             "ranges": [{"start": str(ENTRY), "end_exclusive": str(ENTRY + SIZE)}]}
        ],
    }


class GhidraQemuCorrelatorTests(unittest.TestCase):
    def test_exact_v1_body_and_entry(self):
        r = m.parse_export(valid(), ENTRY, SIZE)
        self.assertTrue(r["functionEntryInsideBody"])
        self.assertTrue(r["ghidraFunctionEntryMatchesNm"])
        self.assertEqual(r["functionIntervalCount"], 1)

    def test_discontiguous_intervals_with_exact_entry(self):
        v = valid()
        v["functions"][0]["ranges"] = [
            {"start": str(ENTRY), "end_exclusive": str(ENTRY + 8)},
            {"start": str(ENTRY + 24), "end_exclusive": str(ENTRY + SIZE)}]
        self.assertEqual(m.parse_export(v, ENTRY, SIZE)["functionIntervalCount"], 2)

    def test_unknown_export_schema_rejected(self):
        v = valid()
        v["schema"] = "untested"
        with self.assertRaises(m.Refusal):
            m.parse_export(v, ENTRY, SIZE)

    def test_ambiguous_function_entry_rejected(self):
        v = valid()
        v["functions"].append(copy.deepcopy(v["functions"][0]))
        with self.assertRaises(m.Refusal):
            m.parse_export(v, ENTRY, SIZE)

    def test_wrong_entry_rejected(self):
        with self.assertRaises(m.Refusal):
            m.parse_export(valid(), ENTRY + 4, SIZE)

    def test_prefix_outside_body_rejected(self):
        v = valid()
        v["functions"][0]["ranges"][0]["start"] = str(ENTRY + 4)
        with self.assertRaises(m.Refusal):
            m.parse_export(v, ENTRY, SIZE)

    def test_body_escape_symbol_rejected(self):
        v = valid()
        v["functions"][0]["ranges"][0]["end_exclusive"] = str(ENTRY + SIZE + 4)
        with self.assertRaises(m.Refusal):
            m.parse_export(v, ENTRY, SIZE)

    def test_overlap_rejected(self):
        v = valid()
        v["functions"][0]["ranges"] = [
            {"start": str(ENTRY), "end_exclusive": str(ENTRY + 16)},
            {"start": str(ENTRY + 8), "end_exclusive": str(ENTRY + SIZE)}]
        with self.assertRaises(m.Refusal):
            m.parse_export(v, ENTRY, SIZE)

    def test_negative_size_symbol_rejected(self):
        with self.assertRaises(m.Refusal):
            m.symbol_size("00400100 00000000 T guarded\n", "guarded")

    def test_unique_symbol_size(self):
        self.assertEqual(m.symbol_size("00400100 00000040 T guarded\n", "guarded"), SIZE)

    def test_non_numeric_image_base_rejected(self):
        v = valid()
        v["image_base"] = "0x400000"
        with self.assertRaises(m.Refusal):
            m.parse_export(v, ENTRY, SIZE)

    def test_unsigned_interval_shape_rejected(self):
        v = valid()
        v["functions"][0]["ranges"][0]["start"] = "-1"
        with self.assertRaises(m.Refusal):
            m.parse_export(v, ENTRY, SIZE)


if __name__ == "__main__":
    unittest.main()
