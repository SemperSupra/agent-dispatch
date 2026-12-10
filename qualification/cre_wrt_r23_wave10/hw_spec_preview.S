/* SPDX-License-Identifier: Apache-2.0 */
/* Offline experimental hardware-specification preview.
 * Not a HostCmd response, device identity, or replacement radio firmware.
 * r0: admitted 120-byte input, r1: actual length,
 * r2: caller-supplied 12-byte synthetic configuration, r3: 16-byte output.
 * Caller owns disjoint, mapped buffers. Return 1 = partial preview;
 * -1 = refused. Never writes the input or indicates command completion.
 */
.syntax unified
.cpu cortex-a9
.arm
.text
.balign 4
.global hw_spec_preview
.type hw_spec_preview,%function
hw_spec_preview:
    cmp r0,#0
    beq reject_leaf
    cmp r2,#0
    beq reject_leaf
    cmp r3,#0
    beq reject_leaf
    cmp r1,#120
    bne reject_leaf
    push {r4-r8,lr}
    mov r4,r0
    mov r5,r2
    mov r6,r3
    ldrb r7,[r4,#0]
    cmp r7,#3
    bne reject
    ldrb r7,[r4,#1]
    cmp r7,#0
    bne reject
    ldrb r7,[r4,#2]
    cmp r7,#120
    bne reject
    ldrb r7,[r4,#3]
    cmp r7,#0
    bne reject
    /* Result and response-only fields are zero in admitted fixture requests. */
    mov r8,#6
check_zero_prefix:
    ldrb r7,[r4,r8]
    cmp r7,#0
    bne reject
    add r8,r8,#1
    cmp r8,#14
    blo check_zero_prefix
check_broadcast:
    ldrb r7,[r4,r8]
    cmp r7,#255
    bne reject
    add r8,r8,#1
    cmp r8,#20
    blo check_broadcast
check_zero_middle:
    ldrb r7,[r4,r8]
    cmp r7,#0
    bne reject
    add r8,r8,#1
    cmp r8,#40
    blo check_zero_middle
    /* Opaque cookie at bytes 40..43 is not consumed or dereferenced. */
    mov r8,#44
check_zero_tail:
    ldrb r7,[r4,r8]
    cmp r7,#0
    bne reject
    add r8,r8,#1
    cmp r8,#120
    blo check_zero_tail
    /* Synthetic fixture only: locally administered unicast address. */
    ldrb r7,[r5,#0]
    cmp r7,#0
    beq reject
    ldrb r7,[r5,#1]
    and r7,r7,#3
    cmp r7,#2
    bne reject
    ldrb r7,[r5,#7]
    cmp r7,#0
    bne reject
    /* Own explicitly partial preview envelope, not OEM wire format. */
    mov r7,#80
    strb r7,[r6,#0]
    mov r7,#86
    strb r7,[r6,#1]
    mov r7,#87
    strb r7,[r6,#2]
    mov r7,#49
    strb r7,[r6,#3]
    mov r8,#0
copy_preview:
    ldrb r7,[r5,r8]
    add r3,r6,#4
    strb r7,[r3,r8]
    add r8,r8,#1
    cmp r8,#12
    blo copy_preview
    mov r0,#1
    pop {r4-r8,pc}
reject:
    mvn r0,#0
    pop {r4-r8,pc}
reject_leaf:
    mvn r0,#0
    bx lr
.size hw_spec_preview, .-hw_spec_preview
.section .note.GNU-stack,"",%progbits
