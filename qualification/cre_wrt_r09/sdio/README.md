# R09 NXP shared SD8887 host interface evidence

This workcell extracts exact public NXP mwifiex host-command and event identifiers from source revision `2e481212d262758cbd4d0fc7ea95a2ad5f704bc3`, preserving each declaration's line number, numeric ID, source hash and public URL. It separately checks register-access, key-management, management-IE and DFS/radar host interface names and events.

**Important scope limit:** These source files are *shared* among multiple Marvell/NXP chipset families and versions. Finding an ID is evidence for the host driver's vocabulary, **not proof the exact WRT3200 SD8887 firmware implements it**. Runtime negotiation, exact stock blob hash, SDIO function transport, actual firmware dispatcher and Bluetooth support must be independently recovered.

The resulting sorted catalog is a source oracle and comparison input for the real SDIO guest-bus rehost. No actual firmware binary is downloaded/decoded by this lane. Public runner uses short execution limits, read-only token, no physical device, RF or flashing.
