# Generic read-only ARM NOR reference

The R33 replication runs the same frozen public upstream Linux/QEMU guest,
synthetic backing construction and independent oracle as R31-B. Two isolated
guests exercise a known synthetic marker and a deliberately different marker.
The positive case qualifies only when guest MTD discovery and a unique
second-bank read witness agree; the negative case must reject the different
marker. Both require the expected unchanged full synthetic backing digest.

The separate build-provenance archive records the actual upstream source,
kernel image/config and initramfs digests, toolchain/QEMU versions and runner
architecture. It is not a vendor firmware artifact. The original qualification
archive format is unchanged. No NIC, real hardware, native equivalence,
erase/program, or release claim.
