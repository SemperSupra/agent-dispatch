/* SPDX-License-Identifier: MIT */
/* Original diagnostic for isolated Tegra X1 QEMU only.
 * Read modeled PMC and CAR status; write only bounded IRAM scratch.
 * No controller state changes or physical execution.
 */
.syntax unified
.cpu arm7tdmi
.arm
.section .text.boot, "ax", %progbits
.global _start
.type _start, %function
_start:
    ldr r3, =0x40011000
    ldr r0, =0x7000e400
    ldr r1, [r0, #0x38]
    str r1, [r3, #0]
    ldr r1, [r0, #0x2c]
    str r1, [r3, #4]
    ldr r0, =0x60006000
    ldr r1, [r0, #0x04]
    str r1, [r3, #8]
    ldr r1, [r0, #0x08]
    str r1, [r3, #12]
    ldr r1, [r0, #0x0c]
    str r1, [r3, #16]
    ldr r1, [r0, #0x10]
    str r1, [r3, #20]
    ldr r1, [r0, #0x14]
    str r1, [r3, #24]
    ldr r1, [r0, #0x18]
    str r1, [r3, #28]
    ldr r1, =0x52383542
    str r1, [r3, #32]
1:  b 1b
.size _start, . - _start
