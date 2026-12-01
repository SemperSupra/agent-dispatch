/* SPDX-License-Identifier: MIT */
/* Source-grounded, original BPMP ARMv7 security-controller reset-vector probe.
 * This only stages Cortex-A57 reset vector; it DOES NOT release CPU0.
 * Probe independent real QMP register and DRAM readback.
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
    ldr r0, =0x6000c230
    ldr r1, =0x80010001
    str r1, [r0]
1:  b 1b
.ltorg
