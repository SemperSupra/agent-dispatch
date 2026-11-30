# R14 actual Marvell 88W sibling firmware donor qualification

Source is the **same immutable upstream mwlwifi commit** as the accepted 88W8964 rehost: `kaloz/mwlwifi@db97edf20fadea2617805006f5230665fadc6a8c`. This commit contains *four real firmware binaries* and Git blob hashes:

| Chip | Size | Blob SHA1 |
|---|---:|---|
| 88W8864 | 118788 | 505f78725910aae63f8d001ccd824c0f1ef129da |
| 88W8897 | 489932 | a3b10c5c1f482e7cc4caa9519104bbcc4f2a85a2 |
| 88W8964 | 451040 | 19665d4c516bca0a46d7a139f1c1ed9c65d4db8b |
| 88W8997 | 176684 | b31b370152ce41d08059bb3878a6eb1bf5d6979a |

Download and verify all four exactly by Git blob hash and size; compute SHA256 and parse downloader records. Use the known 88W8964 record map (855 loads and current-public image SHA256) as an explicit positive control. Query exact 12/20/32-byte sequences of the actual recovered W8964 BBP helper entrypoints (0x7bf0, 0x7c14) against each donor's actual reconstructed, occupied instruction/data bytes.

A zero hit is meaningful negative evidence only at the **exact byte** resolution and configured search region. A hit is merely a candidate, NOT proof of equivalent function, architecture, SoC instruction side effects, or safe transplanted firmware. The multi-chip family may use different offsets, ABI, RTOS and firmware packaging. No full firmware payload or extracted executable bytes are uploaded; all four vendor images live only in the ephemeral public runner.

Follow-on tests should use exact instruction decoding and host-driver ABI cross-reference, with independent negative controls. Physical devices, RF transmission, flashing and protected calibration remain denied.
