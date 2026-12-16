#!/usr/bin/env python3
"""Source-only OpenWrt board/AP profile preflight from an immutable public commit.

No hardware, firmware payloads, private configuration, credentials or network mutation.
"""
from __future__ import annotations

import hashlib
import json
import re
import urllib.request

COMMIT = "f0a60eee2fe051741c643ea6118718aae1ef17fb"
DRIVER_COMMIT = "db97edf20fadea2617805006f5230665fadc6a8c"
PATHS = {
    "image": "target/linux/mvebu/image/cortexa9.mk",
    "network": "target/linux/mvebu/cortexa9/base-files/etc/board.d/02_network",
    "mwlwifi": "package/kernel/mwlwifi/Makefile",
    "hostapd": "package/network/services/hostapd/Makefile",
}
BASE = "https://raw.githubusercontent.com/openwrt/openwrt/" + COMMIT + "/"


def source_block(source: str, definition: str) -> str:
    match = re.search(
        r"(?ms)^define " + re.escape(definition) + r"\r?\n(.*?)^endef[ \t]*$",
        source,
    )
    if match is None:
        raise ValueError("required source block absent: " + definition)
    return match.group(1)


def audit(sources: dict[str, str]) -> dict:
    if set(sources) != set(PATHS):
        raise ValueError("missing or unexpected source paths")
    image = sources["image"]
    parent = source_block(image, "Device/linksys")
    rango = source_block(image, "Device/linksys_wrt3200acm")
    network = sources["network"]
    mwlwifi = sources["mwlwifi"]
    wpad_description = source_block(
        sources["hostapd"], "Package/wpad-basic-mbedtls/description"
    )
    required = [
        ("device model", "DEVICE_MODEL := WRT3200ACM" in rango),
        ("target device tree", "DEVICE_DTS := armada-385-linksys-rango" in rango),
        ("two primary/auxiliary radio modules",
         all(x in rango for x in ("kmod-btmrvl", "kmod-mwifiex-sdio",
                                   "mwlwifi-firmware-88w8964"))),
        ("Ethernet switch module", "kmod-dsa-mv88e6xxx" in rango),
        ("main radio driver", "kmod-mwlwifi" in parent),
        ("stock AP package", "wpad-basic-mbedtls" in parent),
        ("driver source pin", "PKG_SOURCE_VERSION:=" + DRIVER_COMMIT in mwlwifi),
        ("LAN/WAN grouping", bool(re.search(
            r"(?m)^\s*linksys,wrt3200acm\|\\\r?\n"
            r"\s*linksys,wrt32x\)\r?\n"
            r'\s*ucidef_set_interfaces_lan_wan "lan1 lan2 lan3 lan4" "wan"',
            network,
        ))),
        ("wpad package 11r/11w/SAE description",
         all(x in wpad_description for x in
             ("SAE (WPA3-Personal)", "802.11r", "802.11w"))),
    ]
    failed = [label for label, ok in required if not ok]
    if failed:
        raise ValueError("unmatched pinned source declarations: " + ", ".join(failed))

    sha = {
        PATHS[name]: {
            "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
            "bytes": len(content.encode("utf-8")),
        }
        for name, content in sources.items()
    }
    return {
        "mode": "immutable-public-source-only",
        "repository": "openwrt/openwrt",
        "commit": COMMIT,
        "source_sha256": dict(sorted(sha.items())),
        "derived": {
            "board": "linksys,wrt3200acm",
            "lan_ports": ["lan1", "lan2", "lan3", "lan4"],
            "wan_port": "wan",
            "default_package_declarations": [
                "kmod-mwlwifi", "wpad-basic-mbedtls", "kmod-btmrvl",
                "kmod-mwifiex-sdio", "mwlwifi-firmware-88w8964",
                "kmod-dsa-mv88e6xxx",
            ],
            "mwlwifi_source_commit": DRIVER_COMMIT,
            "wpad_basic_package_description": [
                "WPA3-Personal/SAE", "802.11r", "802.11w",
            ],
        },
        "unknowns": [
            "actual radio/driver support for 802.11k/v/r",
            "physical AP WPA3 compatibility",
            "safe regulatory/DFS settings for the specific hardware",
            "client roaming effectiveness and loss on real devices",
            "vendor-specific managed mesh membership",
        ],
        "source_checks": len(required),
        "source_only": True,
        "real_device_tested": False,
        "native_mesh_proven": False,
    }


def acquire() -> dict[str, str]:
    result = {}
    for label, path in PATHS.items():
        request = urllib.request.Request(BASE + path, headers={"User-Agent": "openwrt-source-preflight/1"})
        with urllib.request.urlopen(request, timeout=20) as response:
            data = response.read(300001)
        if not data or len(data) > 300000:
            raise ValueError("bounded source download invalid: " + label)
        result[label] = data.decode("utf-8")
    return result


if __name__ == "__main__":
    print(json.dumps(audit(acquire()), indent=2, sort_keys=True))
