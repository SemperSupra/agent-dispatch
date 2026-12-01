/* SPDX-License-Identifier: MIT */
/* Test-only bootloader parameter handoff, exact public source-built BL31. */
.arch armv8-a
.section .text
.balign 4
.global _start
_start:
    ldr x8,=0x8000a400
    ldr w9,=0x54464131
    str w9,[x8]
    mrs x9,CurrentEL
    str w9,[x8,#4]
    ldr x0,=0xff880000
    ldr x1,=0xff880100
    mov x2,xzr
    mov x3,xzr
    ldr x9,=0xff800000
    dsb sy
.ifndef OMIT_BL31
    br x9
.endif
1:  b 1b
.ltorg
