/* SPDX-License-Identifier: MIT */
/* Original diagnostic limited to ordinary speed calibration and PMC status.
 * No unique IDs, key material, fuse programming or power-control writes.
 * Execute only in the disposable pinned native emulator. */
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
    ldr x21,=0x7000f800
    ldr w9,[x21,#0x114]
    str w9,[x20,#16]
    ldr w9,[x21,#0x130]
    str w9,[x20,#20]
    ldr w9,[x21,#0x134]
    str w9,[x20,#24]
    ldr w9,=0x43414c31
    str w9,[x20,#28]
    ldr w0,=0xc2fffe00
    mov x1,#0xaa
    mov x2,#0x38
    mov x3,xzr
    smc #0
    str w0,[x20,#32]
    str w1,[x20,#36]
    ldr w9,=0x504d4331
    str w9,[x20,#40]
    dsb sy
1:  b 1b
.ltorg
