# CRE Pi VP1 — public native cross-vantage paused-reset control

Independent public-only qualification of QEMU raspi2b/raspi3b; **not stock boot**. No kernel, DTB, SD card, private or proprietary bytes. Parallel board lanes use independent hosted public GitHub Actions runners.

## Observations

Two independently connected QMP streams distinguish an explicit host system_reset request from the separate observer's asynchronous RESET event and timestamp. QTest reads the modeled PL011 flag register before and after the reset. GDB samples the paused target PC through the QEMU stub. QMP records status, CPU enumeration and no-media inventory. The original process must quit with exit zero and no force-kill. Retain raw QMP tape, GDB output and QEMU stderr plus hashed executable and source provenance.

## Boundaries

A QMP event following a host command does not identify a guest-initiated reboot cause. QTest readl stability does not validate PL011 timing, actual UART traffic or full mailbox/SDHOST operation. GDB PC is a paused debug observation, not an executed PC or proof of instruction trace coverage. No source/static Ghidra connection and no connected CRE UI are claimed. Pi3 32-bit vs 64-bit instruction compatibility is not qualified by this fixture.

## Run

- Host oracle: python3 rdte/cre-pi-vp1/pi_vp1.py selftest
- Pi2: python3 rdte/cre-pi-vp1/pi_vp1.py run --board raspi2b --out out/pi2
- Pi3: python3 rdte/cre-pi-vp1/pi_vp1.py run --board raspi3b --out out/pi3

Native requires qemu-system-arm, qemu-system-aarch64, gdb-multiarch and Python 3 (installed in public GHA). Each board is a distinct job, no proprietary downloads or private runtime.

## DLE

Owning Pi #44, VHE #12 and CRE #4 under mark-e-deyoung/ghidra-tools. Public workcell is a test venue; authoritative product/host branch is private and unaffected. Qualify new sensors and effect/retirement contracts before proposing any CRE integration. Do not equate public runner success with stock OS or hardware acceptance.
