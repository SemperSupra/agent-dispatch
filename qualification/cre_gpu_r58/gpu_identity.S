/* SPDX-License-Identifier: MIT */
/* Test-only ordinary GPU identity read; no GPU register writes. */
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
    ldr x21,=0x57000000
    ldr w9,[x21]
    str w9,[x20,#16]
    ldr w9,[x21]
    str w9,[x20,#20]
    ldr w9,=0x47505531
    str w9,[x20,#24]
    dsb sy
1:  b 1b
.ltorg
