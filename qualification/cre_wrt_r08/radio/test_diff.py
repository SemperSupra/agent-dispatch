import unittest
from sd8887_diff import BLOCK,chunks,compare,digest,stats

class DifferentialTests(unittest.TestCase):
    def test_shifted_matching_blocks(self):
        a=b"A"*BLOCK+b"B"*BLOCK+b"C"*BLOCK
        b=b"Q"*BLOCK+a
        result=compare(a,b)
        self.assertEqual(result["shared_4k_blocks_any_alignment"],3)
        self.assertEqual(result["longest_shared_block_run"]["bytes"],3*BLOCK)
        self.assertEqual(result["longest_shared_block_run"]["left_offset"],0)
        self.assertEqual(result["longest_shared_block_run"]["right_offset"],BLOCK)
    def test_no_false_match_on_changed_chunk(self):
        a=b"A"*BLOCK+b"B"*BLOCK
        b=b"A"*BLOCK+b"C"*BLOCK
        self.assertEqual(compare(a,b)["shared_4k_blocks_any_alignment"],1)
        self.assertNotEqual(digest(a),digest(b))
    def test_entropy_descriptive(self):
        x=b"Z"*(BLOCK*2)
        s=stats(x)
        self.assertEqual(s["whole_file_entropy_bits_per_byte"],0.0)
        self.assertEqual(s["full_blocks"],2)

if __name__=="__main__":
    unittest.main()
