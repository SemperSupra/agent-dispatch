"""Deterministic controls for the ordinary driver readiness comparison."""
import unittest
from readiness import evaluate, guest_init
from run import digest

D = digest(b"synthetic readiness")
S1 = "VHE_USB_SAMPLE attempt=1 disks=0 interfaces=1 node=0 state=pending"
S2 = S1.replace("attempt=1 ", "attempt=2 ")
S3 = "VHE_USB_SAMPLE attempt=3 disks=1 interfaces=1 node=1 state=ready"
LOAD = "VHE_USB_DRIVER attempt=2 loaded=1"
PRESENT = ("VHE_USB_STORAGE result=present disk=sda sectors=2048 ro=1 sha256="
           + D + " path=/sys/devices/pci0000:00/usb2/2-1/2-1:1.0/host0/target0:0:0/0:0:0:0 hubs=2 interfaces=1")
INCOMPLETE = "VHE_USB_STORAGE result=incomplete hubs=2 observations=15 seen_presence=1"
DELAYED = "\n".join((S1, S2, LOAD, S3, PRESENT))
WITHHELD = "\n".join([S1.replace("attempt=1 ", f"attempt={i} ") for i in range(1, 16)] + [INCOMPLETE])


class ReadinessTests(unittest.TestCase):
    def test_positive(self):
        for name, trace in (("delayed", DELAYED), ("withheld", WITHHELD)):
            with self.subTest(name=name):
                self.assertTrue(evaluate(name, trace, D)[0])

    def test_withheld_controls(self):
        for trace in (WITHHELD.replace("result=incomplete", "result=absent"),
                      WITHHELD.replace("seen_presence=1", "seen_presence=0"),
                      WITHHELD.replace(S1 + "\n", ""),
                      WITHHELD.replace(INCOMPLETE, LOAD + "\n" + INCOMPLETE)):
            with self.subTest(trace=trace[-100:]):
                self.assertFalse(evaluate("withheld", trace, D)[0])

    def test_delayed_controls(self):
        for trace in (DELAYED.replace(S2 + "\n", ""),
                      DELAYED.replace(LOAD + "\n", ""),
                      DELAYED.replace(LOAD, LOAD.replace("attempt=2", "attempt=1")),
                      DELAYED.replace(S3, S3.replace("node=1", "node=0")),
                      DELAYED.replace(D, "0" * 64),
                      DELAYED + "\n" + PRESENT):
            with self.subTest(trace=trace[-100:]):
                self.assertFalse(evaluate("delayed", trace, D)[0])

    def test_producer_observation_order(self):
        def trace(states, marker):
            rows = []
            for i, state in enumerate(states, 1):
                values = {"p": (0, 1, 0, "pending"), "e": (0, 0, 0, "empty"),
                          "d": (1, 1, 0, "pending"), "r": (1, 1, 1, "ready")}
                disks, interfaces, node, kind = values[state]
                rows.append(f"VHE_USB_SAMPLE attempt={i} disks={disks} interfaces={interfaces} node={node} state={kind}")
                if i == marker[1]:
                    rows.append(f"VHE_USB_DRIVER attempt={marker[0]} loaded=1")
            return "\n".join(rows + [PRESENT])
        for states, marker in (("ppr", (2, 2)), ("eppr", (3, 3)),
                               ("epppr", (3, 3)), ("pepr", (3, 3))):
            with self.subTest(states=states, marker=marker):
                self.assertTrue(evaluate("delayed", trace(states, marker), D)[0])
        for states, marker in (("pppr", (3, 3)), ("ppppr", (4, 4)),
                               ("pper", (2, 3)), ("ppdr", (2, 3)),
                               ("pprr", (2, 2)), ("pprpr", (2, 2)),
                               ("pprer", (2, 2))):
            with self.subTest(states=states, marker=marker):
                self.assertFalse(evaluate("delayed", trace(states, marker), D)[0])

    def test_profile(self):
        self.assertIn("VHE_USB_SAMPLE", guest_init("withheld"))
        self.assertNotIn("VHE_USB_DRIVER", guest_init("withheld"))
        self.assertIn("VHE_USB_DRIVER", guest_init("delayed"))
        with self.assertRaises(ValueError):
            guest_init("unknown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
