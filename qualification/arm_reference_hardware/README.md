# Generic ARM reference functional qualification

This is an isolated QEMU virt ARMv7 fixture, not a model of any physical board or a firmware compatibility claim. The workflow qualifies two ordinary block transports and two ordinary Ethernet transports on a pinned public OpenWrt reference kernel. Each case runs independently. No external guest default route, real storage, real network equipment, or credentials are required.

## Acceptance

- Guest console and timer interrupt observations must be present.
- Block cases must demonstrate known synthetic data, guest write/readback and read-only rejection, interrupt progression, and independently verified host backing bytes.
- Ethernet cases must demonstrate controlled virtual link-down denial, link-up packet transfer, retained static address and interrupt progression.
- Missing, duplicate or contradictory evidence is a HOLD; a provider green check alone is not acceptance.

R30 performs a fresh replication of the four R29 green cells without changes to the exercising code or oracle. The R29 NOR result remains an explicit HOLD because the stock guest did not enumerate MTD. NOR discovery is out of this replication scope; a separate generic guest discovery fixture is required before accepting any NOR functionality. Qualification is scoped to the public reference and does not imply operational availability.
