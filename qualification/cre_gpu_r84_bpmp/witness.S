/* SPDX-License-Identifier: MIT */
/* Original diagnostic for isolated Tegra X1 QEMU only.
 * Read two ordinary modeled PMC status registers; write three words to IRAM.
 * No controller state change, firmware trust change or physical execution.
 */
.syntax unified
.cpu arm7tdmi
.arm
.section .text.boot, "ax", %progbits
.global _start
.type _start, %function
_start:
    ldr r0, =0x7000e400
    ldr r1, [r0, #0x38]
    ldr r2, [r0, #0x2c]
    ldr r3, =0x40011000
    str r1, [r3]
    str r2, [r3, #4]
    ldr r1, =0x52383442
    str r1, [r3, #8]
1:  b 1b
.size _start, . - _start
