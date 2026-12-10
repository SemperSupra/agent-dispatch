"""Deterministic controls for the ordinary virtual USB lifecycle fixture."""
import unittest
from lifecycle import EXPECTED, records, GUEST

EMPTY = "VHE_USB_STAGE stage=0 result=absent hubs=2 observations=2"
A = ("VHE_USB_STAGE stage=1 result=present disk=sda sectors=2048 ro=1 sha256="
     + EXPECTED[0] + " path=/sys/devices/pci0000:00/usb2/2-1/2-1:1.0/host0/target0:0:0/0:0:0:0 hubs=2 interfaces=1")
B = A.replace("stage=1", "stage=3").replace(EXPECTED[0], EXPECTED[1])
TRACE = "\n".join((EMPTY, A, EMPTY.replace("stage=0", "stage=2"), B,
                   EMPTY.replace("stage=0", "stage=4")))


class LifecycleTests(unittest.TestCase):
    def test_complete_and_partial(self):
        self.assertEqual(len(records(TRACE)), 5)
        self.assertEqual(len(records(EMPTY)), 1)
        self.assertEqual(records("ordinary guest boot output"), [])

    def test_stage_controls(self):
        for bad in (TRACE.replace("stage=2", "stage=1"),
                    TRACE.replace(A + "\n", ""),
                    TRACE + "\n" + EMPTY,
                    TRACE.replace("observations=2", "observations=1"),
                    TRACE.replace("hubs=2", "hubs=0")):
            with self.subTest(case=bad[:100]):
                with self.assertRaises(ValueError):
                    records(bad)

    def test_media_controls(self):
        for bad in (TRACE.replace(EXPECTED[1], EXPECTED[0]),
                    TRACE.replace("ro=1", "ro=0"),
                    TRACE.replace("2-1/", "2-2/"),
                    TRACE.replace("sectors=2048", "sectors=4096"),
                    TRACE.replace("disk=sda", "disk=sda disk=sdb")):
            with self.subTest(case=bad[:100]):
                with self.assertRaises(ValueError):
                    records(bad)

    def test_guest_script(self):
        self.assertIn('disk="\u0024{p##*/}"', GUEST)
        self.assertIn('checksum="\u0024{checksum%% *}"', GUEST)
        self.assertNotIn('\\' + '$' + '{', GUEST)


if __name__ == "__main__":
    unittest.main(verbosity=2)
