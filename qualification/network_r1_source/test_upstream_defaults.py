"""Check public upstream DHCP defaults, independently of board declarations."""
import hashlib
import shlex
import unittest
import urllib.request

from source_audit import BASE

PATH = "package/network/services/dnsmasq/files/dhcp.conf"
BLOB = "d5b9dfa018c146a0031920f75c4614f9b2681c4b"


class StockServiceProfile(unittest.TestCase):
    def test_upstream_default_is_routed_lan_profile(self):
        with urllib.request.urlopen(BASE + PATH, timeout=30) as response:
            data = response.read(65537)
        self.assertLessEqual(len(data), 65536)
        raw = f"blob {len(data)}\0".encode() + data
        self.assertEqual(hashlib.sha1(raw).hexdigest(), BLOB)
        sections = {}
        active = None
        for line in data.decode().splitlines():
            tokens = shlex.split(line, comments=True)
            if tokens[:1] == ["config"]:
                active = None
                if tokens[1] == "dhcp":
                    self.assertNotIn(tokens[2], sections)
                    active = sections[tokens[2]] = {}
            elif active is not None and tokens[:1] == ["option"]:
                _, key, value = tokens
                self.assertNotIn(key, active)
                active[key] = value
        self.assertEqual(sections["lan"], dict(interface="lan", start="100",
                                               limit="150", leasetime="12h"))
        self.assertEqual(sections["wan"], dict(interface="wan", ignore="1"))
        print("SOURCE_ONLY DHCP LAN pool declared, WAN ignored, runtime unknown",
              hashlib.sha256(data).hexdigest())
