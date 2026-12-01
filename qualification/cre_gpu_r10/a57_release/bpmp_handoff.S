/* SPDX-License-Identifier: MIT */
/* Original bounded BPMP ARMv7A test: program source-defined A57 rvbar,
 * unpowergate CPU0 via PMC, deassert reset via CAR. Two independently
 * assembled adversarial variants OMIT_PMC and OMIT_CAR.
 * This is a diagnostic firmware-independent handoff, NOT NVIDIA MB1.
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

    /* Security Boot AA64_RESET_LOW = 0x80010000 | bit0 selector */
    ldr r0, =0x6000c230
    ldr r1, =0x80010001
    str r1, [r0]

.ifndef OMIT_PMC
    /* PMC PWRGATE_TOGGLE = start bit8 | T210 CPU0 partition 14 */
    ldr r0, =0x7000e430
    ldr r1, =0x0000010e
    str r1, [r0]
.endif
.ifndef OMIT_CAR
    /* CAR CLK_RST base 0x60006000 + RST_CPU_CMPLX_CLR 0x454 */
    ldr r0, =0x60006454
    mov r1, #1
    str r1, [r0]
.endif
1:  b 1b
.ltorg
