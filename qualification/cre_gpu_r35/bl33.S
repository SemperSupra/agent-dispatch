/* SPDX-License-Identifier: MIT */
/* BL33 diagnostic witness, no Linux or original NVIDIA boot firmware.
 * Two benign read-only firmware queries, no protected register writes. */
.arch armv8-a
.section .text
.balign 4
.global _start
_start:
    ldr x20,=0x8000a400
    ldr w9,=0x424c3333
    str w9,[x20,#8]
    mrs x9,CurrentEL
    str w9,[x20,#12]
    str x0,[x20,#16]
    movz w0,#0x8400,lsl #16
    mov x1,xzr
    mov x2,xzr
    mov x3,xzr
    smc #0
    str w0,[x20,#24]
    ldr w9,=0x53564331
    str w9,[x20,#28]
    ldr w0,=0xc2fffe00
    mov x1,#0xaa
    mov x2,#0x40
    mov x3,xzr
    smc #0
    str w0,[x20,#32]
    str w1,[x20,#36]
    ldr w9,=0x53564332
    str w9,[x20,#40]
    dsb sy
1:  b 1b
.ltorg
