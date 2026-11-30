/* SPDX-License-Identifier: Apache-2.0 */
/* R21 original source-built ARMv7-A 88W8964 host-command BBP test slice.
 *
 * This is NOT a complete radio firmware, loader, RTOS, IRQ implementation
 * or physical flash candidate. Contract derived from public mwlwifi source:
 * 16-byte BBP command (0x001a), action u16 at 8, BBP offset u16 at 10,
 * 8-bit value at 12. Only BBP index 0x83 is experimentally supported.
 *
 * Entry: r0 points at a writable 16-byte packet; LR is a test return target.
 * Success: packet command |= 0x8000; result field = 0; r0=0.
 * Declined/malformed: packet unchanged; no MMIO; r0=-1.
 * This refusal behavior is our design, NOT a claim of OEM firmware behavior.
 */
.syntax unified
.cpu cortex-a9
.arm
.text
.balign 4
.global cre_hostcmd_bbp
.type cre_hostcmd_bbp, %function
cre_hostcmd_bbp:
    push {r4-r6, lr}
    mov r4, r0

    ldrh r5, [r4, #0]   /* command, host little-endian */
    cmp r5, #0x1a
    bne .Ldenied
    ldrh r5, [r4, #2]   /* total command size */
    cmp r5, #16
    bne .Ldenied

    ldrh r5, [r4, #10]  /* BBP index */
    cmp r5, #0x83
    bne .Ldenied
    /* Driver zeroes 3 trailing reserved bytes. Decline nonconformant data. */
    ldrb r5, [r4, #13]
    cmp r5, #0
    bne .Ldenied
    ldrb r5, [r4, #14]
    cmp r5, #0
    bne .Ldenied
    ldrb r5, [r4, #15]
    cmp r5, #0
    bne .Ldenied

    ldrh r5, [r4, #8]   /* WL_GET=0, WL_SET=1 */
    cmp r5, #0
    beq .Lget
    cmp r5, #1
    bne .Ldenied

.Lset:
    mov r0, #0x83
    ldrb r1, [r4, #12]
    bl cre_bbp_write
    cmp r0, #0x83      /* independently observed helper return */
    bne .Ldenied
    b .Lsuccess

.Lget:
    mov r0, #0x83
    bl cre_bbp_read
    and r0, r0, #0xff /* host packet is u8, hardware register is 32-bit */
    strb r0, [r4, #12]

.Lsuccess:
    mov r5, #0
    strh r5, [r4, #6]  /* source-declared HOSTCMD_RESULT_OK */
    ldrh r5, [r4, #0]
    orr r5, r5, #0x8000 /* driver polling expects cmd | 0x8000 */
    strh r5, [r4, #0]
    mov r0, #0
    pop {r4-r6, pc}

.Ldenied:
    mvn r0, #0
    pop {r4-r6, pc}
.size cre_hostcmd_bbp, .-cre_hostcmd_bbp

/* Independent R20-compatible bounded BBP MMIO helpers.
 * CPU MMIO address 0xA000420C is confirmed only for register index 0x83.
 */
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
