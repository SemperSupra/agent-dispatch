/* SPDX-License-Identifier: Apache-2.0 */
/* Synthetic offline startup fixture, not a radio reset vector or loader image.
 * r0/r1 are a test caller's admitted buffer/length. No device or MMIO.
 * Clears independent lifecycle state, calls own diagnostic and quiesces.
 */
.syntax unified
.cpu cortex-a9
.arm
.section .text.start,"ax",%progbits
.balign 4
.global fixture_start
.global fixture_done
.type fixture_start,%function
fixture_start:
    ldr sp, =0x31000
    push {r0,r1}
    ldr r2, =fixture_state
    mov r3, #4
    mov r12, #0
clear_state:
    str r12, [r2], #4
    subs r3, r3, #1
    bne clear_state
    pop {r0,r1}
    bl cre_version_query
    ldr r2, =fixture_state
    str r0, [r2,#4]
    mov r3, #1
    str r3, [r2]
    b fixture_done
fixture_done:
    b fixture_done
.ltorg
.size fixture_start, .-fixture_start
.section .bss.fixture,"aw",%nobits
.balign 4
.global fixture_state
fixture_state:
    .space 16
.section .note.GNU-stack,"",%progbits
