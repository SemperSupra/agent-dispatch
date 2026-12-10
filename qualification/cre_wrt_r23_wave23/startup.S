/* SPDX-License-Identifier: Apache-2.0 */
/* Independently authored fixture entry, NOT a target reset vector. */
.syntax unified
.cpu cortex-a9
.arm
.section .text.runtime_start,"ax",%progbits
.balign 4
.global runtime_start
.type runtime_start,%function
runtime_start:
    ldr sp, =0x20000f00
    push {r4,lr}
    bl runtime_main
    pop {r4,pc}
.ltorg
.size runtime_start,.-runtime_start
.section .note.GNU-stack,"",%progbits
