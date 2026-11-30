import unittest
from sd8887_anchors import find_candidates,rolling,K

class AnchorTests(unittest.TestCase):
    def test_relocated_unaligned_common_sequence(self):
        shared=bytes(range(1,101))*2
        a=b"tiny-"+shared+b"end"
        b=b"x"+shared+b"yy"
        result=find_candidates(a,b)
        self.assertGreater(result["exact_anchor_hits"],0)
        self.assertTrue(any(s["length"]>=len(shared) and s["left_offset"]==5 and s["right_offset"]==1
                            for s in result["best_bounded_spans"]))
    def test_no_false_common_code(self):
        a=b"A"*100+b"B"*100
        b=b"C"*100+b"D"*100
        self.assertEqual(find_candidates(a,b)["exact_anchor_hits"],0)
    def test_rolling_consistency(self):
        source=bytes(range(1,127))*2
        h=list(rolling(source))
        self.assertEqual(h[0][0],0)
        self.assertEqual(len(h),len(source)-K+1)
        self.assertEqual(len(set(x for _,x in h[:64])),64)

if __name__=="__main__":
    unittest.main()
