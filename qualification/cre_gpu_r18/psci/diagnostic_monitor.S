/* SPDX-License-Identifier: MIT */
/* Test-only EL3 query monitor. Not a complete PSCI implementation.
 * No CPU power, suspend, reset, memory remap or firmware operations are
 * implemented. Unknown operations return NOT_SUPPORTED. Only VERSION
 * responds with a controlled diagnostic value (0.2 or conflict 0.1).
 * R12 boot markers and original Linux x0..x3 entry contract retained.
 */
.arch armv8-a
.section .text
.balign 4
.global _start
.type _start,%function
_start:
    ldr x8, =0x8400a210
    ldr w9, =0xe3a0b001
    str w9,[x8]
    ldr x1, =0x8400a220
    stp xzr,xzr,[x1]
    stp xzr,xzr,[x1,#16]
    adr x9,vectors
    msr vbar_el3,x9
    mov x9,#0x501
    msr scr_el3,x9
    mov x9,#0x3c9
    msr spsr_el3,x9
    adr x9,el2_entry
    msr elr_el3,x9
    dsb sy
    isb
    eret
el2_entry:
    mrs x9,CurrentEL
    str w9,[x8,#4]
    ldr w9,=0xe2a0b002
    str w9,[x8,#8]
    ldr x0,=0x88000000
    mov x1,xzr
    mov x2,xzr
    mov x3,xzr
    ldr x9,=0x80080000
.ifndef OMIT_KERNEL_BRANCH
    br x9
.endif
1:  b 1b

/* AArch64 lower-EL synchronous vector. Preserve x4..x30. */
smc_handler:
    ldr x1,=0x8400a220
    mrs x2,esr_el3
    lsr x3,x2,#26
    cmp x3,#0x17
    b.ne unexpected
    ldr w3,[x1]
    cbnz w3,2f
    str w0,[x1,#4]
    str w2,[x1,#8]
2:  str w0,[x1,#16]
    str w2,[x1,#20]
    movz w2,#0x8400,lsl #16
    cmp w0,w2
    b.ne unsupported
.ifdef VERSION_CONFLICT
    mov w0,#1
.else
    mov w0,#2
.endif
    b record
unsupported:
    movn x0,#0
record:
    str w0,[x1,#24]
    cbnz w3,3f
    str w0,[x1,#12]
3:  add w3,w3,#1
    str w3,[x1]
    dsb sy
    mov x1,xzr
    mov x2,xzr
    mov x3,xzr
    eret
unexpected:
    ldr x1,=0x8400a220
    mrs x2,esr_el3
    str w2,[x1,#28]
    dsb sy
4:  b 4b
.ltorg
/* The diagnostic loader admits at most 4096 bytes; code + vector table
 * remain in the initial 4 KiB aligned boot shim region.
 */
.balign 2048
vectors:
.rept 8
    b unexpected
    .space 124
.endr
    b smc_handler
    .space 124
.rept 7
    b unexpected
    .space 124
.endr
