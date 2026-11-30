# R05 independent actual NVIDIA GPL nvgpu userspace HAL experiment

This is a parallel source-ownership lane to the R05 native Maxwell QEMU instruction experiment. It does NOT modify GPU PR #1202, the stock Jetson image or GPU model. It uses exact public OE4T mirror branch l4t/l4t-r32.7.6 at immutable commit 7fbefcbf4b39643ab414454e6e4154865b333757, previously MAF source-qualified.

The original NVIDIA authors provide userspace/Makefile, an original nvgpu_unit runner, native libnvgpu-drv.so compiled from original GPL driver C, and POSIX mock I/O/bitops test units. Public free-tier GHA compiles and executes these actual components instead of a new synthetic replacement. Preserve actual build/test failure, and never claim success before terminal evidence. CI publishes only source hashes and bounded build/unit logs, not binaries.

PASS would prove source-built native POSIX nvgpu HAL code and mock-I/O units on an Ubuntu CPU. This is NOT original NVIDIA Linux 4.9 platform driver in an ARM64 Jetson B01 guest, NOT actual GPU ioctl, GPU memory, firmware load, CRE live protection or silicon. Source equivalence to original NVIDIA R32.7.6 public_sources.tbz2 archive remains UNKNOWN.

Next: boot authentic Linux against virtual T210, observe actual gk20a_probe and first unsupported clock/reset/MMIO/firmware boundary; perform real GPU QTest/CRE effect validation. This donor-source test is a credibility gate, not a detour from integrated source-owner GPU instruction work. Any failure remains held with exact reproducible stage and correction, no newer driver substitution.
