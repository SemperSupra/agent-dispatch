/* SPDX-License-Identifier: MIT */
/* Original ARM64 Cortex-A57 diagnostic code, not NVIDIA secure boot.
 * QEMU's explicitly non-authentic generic loader provides the PC for CPU0.
 * A QMP host memory readback is required to prove the STR executed.
 */
.arch armv8-a
.section .text
.balign 4
.global _start
.type _start, %function
_start:
    ldr x0, =0x8000a204
    ldr w1, =0xc0fe0123
    str w1, [x0]
1:  b 1b
.ltorg
