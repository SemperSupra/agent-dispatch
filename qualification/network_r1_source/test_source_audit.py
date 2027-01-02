import copy
import unittest
from source_audit import PATHS, audit, source_block

SOURCES = {
    "image": """
define Device/linksys
  DEVICE_PACKAGES := kmod-mwlwifi wpad-basic-mbedtls
endef
define Device/linksys_wrt3200acm
  DEVICE_MODEL := WRT3200ACM
  DEVICE_DTS := armada-385-linksys-rango
  DEVICE_PACKAGES += kmod-btmrvl kmod-mwifiex-sdio mwlwifi-firmware-88w8964 \
    kmod-dsa-mv88e6xxx
endef
""",
    "network": r"""
    linksys,wrt3200acm|\
    linksys,wrt32x)
        ucidef_set_interfaces_lan_wan "lan1 lan2 lan3 lan4" "wan"
""",
    "mwlwifi": """
PKG_SOURCE_VERSION:=db97edf20fadea2617805006f5230665fadc6a8c
""",
    "hostapd": """
define Package/wpad-basic-mbedtls/description
 This contains WPA-PSK, SAE (WPA3-Personal), 802.11r and 802.11w support.
endef
""",
}


class PublicSourceOnlyTests(unittest.TestCase):
    def test_synthetic_source_contract(self):
        output = audit(SOURCES)
        self.assertEqual(output["source_checks"], 9)
        self.assertTrue(output["source_only"])
        self.assertFalse(output["real_device_tested"])
        self.assertFalse(output["native_mesh_proven"])
        self.assertEqual(output["derived"]["lan_ports"], ["lan1", "lan2", "lan3", "lan4"])

    def test_missing_target_definition_refused(self):
        bad = copy.deepcopy(SOURCES)
        bad["image"] = bad["image"].replace("Device/linksys_wrt3200acm", "Device/other")
        with self.assertRaises(ValueError):
            audit(bad)

    def test_false_driver_revision_refused(self):
        bad = copy.deepcopy(SOURCES)
        bad["mwlwifi"] = bad["mwlwifi"].replace("db97edf", "1111111")
        with self.assertRaisesRegex(ValueError, "driver source pin"):
            audit(bad)

    def test_false_lan_map_refused(self):
        bad = copy.deepcopy(SOURCES)
        bad["network"] = bad["network"].replace('"lan1 lan2 lan3 lan4"', '"lan0"')
        with self.assertRaisesRegex(ValueError, "LAN/WAN"):
            audit(bad)

    def test_false_security_description_refused(self):
        bad = copy.deepcopy(SOURCES)
        bad["hostapd"] = bad["hostapd"].replace("802.11r", "802.11k")
        with self.assertRaisesRegex(ValueError, "11r/11w"):
            audit(bad)

    def test_unexpected_or_missing_source_refused(self):
        for bad in [dict(SOURCES, extra="x"), {k: v for k, v in SOURCES.items() if k != "mwlwifi"}]:
            with self.assertRaises(ValueError):
                audit(bad)

    def test_no_device_claim_from_source(self):
        output = audit(SOURCES)
        self.assertIn("actual radio/driver support for 802.11k/v/r", output["unknowns"])
        self.assertFalse(output["native_mesh_proven"])
        self.assertFalse(output["real_device_tested"])

    def test_source_block_not_inferred_when_missing(self):
        with self.assertRaises(ValueError):
            source_block(SOURCES["image"], "Device/never-existed")


if __name__ == "__main__":
    unittest.main()
