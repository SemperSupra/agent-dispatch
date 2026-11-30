/* SPDX-License-Identifier: Apache-2.0 */
/* Independently authored ARMv7 BBP helper-contract candidate.
 * NOT a complete radio firmware image or flashable payload.
 * Observed calling convention: r0=index, r1=value for writes, LR=return.
 * Only BBP index 0x83 is admitted; unknown indices return r0=-1.
 */
.syntax unified
.cpu cortex-a9
.arm
.text
.balign 4
.global cre_bbp_read
.type cre_bbp_read, %function
cre_bbp_read:
    cmp r0, #0x83
    bne .Lread_deny
    movw r2, #0x420c
    movt r2, #0xa000
    ldr r0, [r2]
    bx lr
.Lread_deny:
    mvn r0, #0
    bx lr
.size cre_bbp_read, .-cre_bbp_read

.balign 4
.global cre_bbp_write
.type cre_bbp_write, %function
cre_bbp_write:
    cmp r0, #0x83
    bne .Lwrite_deny
    movw r2, #0x420c
    movt r2, #0xa000
    str r1, [r2]
    bx lr
.Lwrite_deny:
    mvn r0, #0
    bx lr
.size cre_bbp_write, .-cre_bbp_write
.section .note.GNU-stack,"",%progbits
