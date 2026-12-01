/* SPDX-License-Identifier: MIT */
/* Original, bounded ARMv7 BPMP/AVP execution proof for source-built Tegra QEMU.
 * External QMP physical RAM readback must confirm this write.
 * This is not a real NVIDIA MB1 firmware or ARM64 Linux bootloader.
 */
.syntax unified
.arm
.section .text
.balign 4
.global _start
.type _start, %function
_start:
    ldr r0, =0x8000a200
    ldr r1, =0xba5e0f00
    str r1, [r0]
1:  b 1b
.ltorg
