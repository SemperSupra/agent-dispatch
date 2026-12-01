/* SPDX-License-Identifier: MIT */
/* Original freestanding Cortex-A57 ARM64 diagnostic: only if actual BPMP
 * has released CPU0 at selected rvbar should this write occur.
 * External QMP physical RAM readback is the oracle.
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
