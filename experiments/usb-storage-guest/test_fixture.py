#!/usr/bin/env python3
"""Offline regression controls for the ordinary stock USB storage fixture."""
import re
import subprocess
import unittest

from run import GUEST_INIT, digest, parse_report, verdict

EXPECTED = digest(b"synthetic test payload")
PATH = "/sys/devices/pci0000:00/0000:00:01.0/usb2/2-1/2-1:1.0/host0/target0:0:0/0:0:0:0"
PRESENT = ("VHE_USB_STORAGE result=present disk=sda sectors=2048 ro=1 sha256="
           + EXPECTED + " path=" + PATH + " hubs=2 interfaces=1")
ABSENT = "VHE_USB_STORAGE result=absent hubs=2 observations=15 seen_presence=0"


class ObservationTests(unittest.TestCase):
    def check(self, line, expected, want):
        report, count = parse_report(line)
        self.assertEqual(count == 1 and verdict(report, expected), want)

    def test_present(self):
        self.check(PRESENT, EXPECTED, True)

    def test_absent(self):
        self.check(ABSENT, None, True)

    def test_absent_rejects_incomplete(self):
        for line in (ABSENT.replace("seen_presence=0", "seen_presence=1"),
                     ABSENT.replace("result=absent", "result=incomplete"),
                     ABSENT.replace(" observations=15", ""),
                     ABSENT.replace("observations=15", "observations=14"),
                     ABSENT.replace("hubs=2", "hubs=0")):
            with self.subTest(line=line):
                self.check(line, None, False)

    def test_malformed_and_wrong_present(self):
        for line in (PRESENT.replace("result=present", "result=absent result=present"),
                     PRESENT.replace("sha256=", "sha256=wrong sha256="),
                     PRESENT.replace(" disk=sda", ""),
                     PRESENT.replace("disk=sda", "disk=nvme0n1"),
                     PRESENT + " extra=1",
                     PRESENT + " bare",
                     PRESENT.replace(PATH, "/sys/devices/usb_fake"),
                     PRESENT.replace("ro=1", "ro=0"),
                     PRESENT.replace(EXPECTED, "0" * 64),
                     PRESENT + "\n" + PRESENT,
                     PRESENT.replace("hubs=2", "hubs=0"),
                     PRESENT.replace("interfaces=1", "interfaces=0"),
                     PRESENT.replace("sectors=2048", "sectors=4096"),
                     PRESENT.replace("disk=sda", "disk=")):
            with self.subTest(line=line):
                self.check(line, EXPECTED, False)

    def test_payload_and_case_binding(self):
        self.check(PRESENT, digest(b"another payload"), False)
        self.check(PRESENT, None, False)
        self.check(ABSENT, EXPECTED, False)

    def shell_helper(self, name, *args):
        helper = re.search(r"^" + name + r"\(\) \{\n.*?^\}", GUEST_INIT,
                           re.MULTILINE | re.DOTALL)
        self.assertIsNotNone(helper)
        return subprocess.check_output(
            ["sh", "-c", helper.group(0) + "\n" + name + ' "$@"',
             "fixture", *args], text=True, timeout=5).strip()

    def test_guest_sample_states(self):
        cases = {
            ("0", "0", "0"): "empty",
            ("1", "1", "1"): "ready",
            ("0", "1", "0"): "pending",
            ("1", "0", "0"): "pending",
            ("1", "0", "1"): "pending",
            ("1", "1", "0"): "pending",
            ("2", "1", "1"): "unexpected",
            ("0", "2", "0"): "unexpected",
            ("0", "0", "1"): "unexpected",
        }
        for args, want in cases.items():
            with self.subTest(args=args):
                self.assertEqual(self.shell_helper("sample_state", *args), want)

    def test_guest_absence_state(self):
        for seen, want in (("0", "absent"), ("1", "incomplete"), ("2", "error")):
            with self.subTest(seen=seen):
                self.assertEqual(self.shell_helper("absence_state", seen), want)


if __name__ == "__main__":
    unittest.main(verbosity=2)
