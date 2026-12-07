/* SPDX-License-Identifier: Apache-2.0 */
/* Independent offline ARM version-query service.
 * r0: admitted request buffer; r1: actual buffer size.
 * Scope: selector zero, own experimental identity, no device or MMIO.
 * Return 0 for success or -1 without mutation for unsupported requests.
 * The caller must admit a writable buffer; this is not a native driver.
 */
.syntax unified
.cpu cortex-a9
.arm
.text
.balign 4
.global cre_version_query
.type cre_version_query, %function
cre_version_query:
    cmp r0, #0
    beq reject
    cmp r1, #137
    bne reject
    ldrb r2, [r0, #0]
    cmp r2, #0x97
    bne reject
    ldrb r2, [r0, #1]
    cmp r2, #0
    bne reject
    ldrb r2, [r0, #2]
    cmp r2, #137
    bne reject
    ldrb r2, [r0, #3]
    cmp r2, #0
    bne reject
    ldrb r2, [r0, #6]
    cmp r2, #0
    bne reject
    ldrb r2, [r0, #7]
    cmp r2, #0
    bne reject
    ldrb r2, [r0, #8]
    cmp r2, #0
    bne reject
    add r2, r0, #9
    mov r1, #128
    mov r3, #0
clear_version:
    strb r3, [r2], #1
    subs r1, r1, #1
    bne clear_version
    adr r12, version_text
    add r2, r0, #9
copy_version:
    ldrb r3, [r12], #1
    strb r3, [r2], #1
    cmp r3, #0
    bne copy_version
    mov r2, #0x80
    strb r2, [r0, #1]
    mov r0, #0
    bx lr
reject:
    mvn r0, #0
    bx lr
.size cre_version_query, .-cre_version_query
.balign 4
version_text:
    .asciz "RDTE-EXPERIMENTAL-0.1"
.balign 4
.section .note.GNU-stack,"",%progbits
