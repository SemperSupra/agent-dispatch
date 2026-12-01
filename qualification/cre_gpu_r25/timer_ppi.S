/* SPDX-License-Identifier: MIT */
/* Original diagnostic for modeled non-secure physical architected timer
 * (PPI 30) and GICv2. CPU IRQ remains masked: explicit IAR polling
 * is not proof of interrupt delivery, scheduler wakeup or silicon parity.
 * All effects limited to a disposable, source-pinned emulator. */
.arch armv8-a
.section .text
.balign 4
.global _start
.type _start,%function
_start:
    ldr x20,=0x8000a300
    ldr w0,=0x54494d45
    str w0,[x20]
    mrs x0,CurrentEL
    str w0,[x20,#4]
    /* Secure view: group 1 physical timer PPI, priority and interface. */
    ldr x21,=0x50041000
    ldr x22,=0x50042000
    mov w0,#0x40000000
    str w0,[x21,#0x180]
    str w0,[x21,#0x280]
    ldr w1,[x21,#0x80]
    orr w1,w1,w0
    str w1,[x21,#0x80]
    mov w1,#0xa0
    strb w1,[x21,#0x41e]
.ifndef OMIT_GIC
    str w0,[x21,#0x100]
.endif
    mov w1,#2
    str w1,[x21]
    str w1,[x22]
    mov w1,#0xff
    str w1,[x22,#4]
    dsb sy
    mov x0,#0x501
    msr scr_el3,x0
    mov x0,#0x3c9
    msr spsr_el3,x0
    adr x0,el2
    msr elr_el3,x0
    isb
    eret
el2:
    mov x0,#3
    msr cnthctl_el2,x0
    msr cntvoff_el2,xzr
    mov x0,#0x80000000
    msr hcr_el2,x0
    mov x0,#0x3c5
    msr spsr_el2,x0
    adr x0,el1
    msr elr_el2,x0
    isb
    eret
el1:
    mrs x0,CurrentEL
    str w0,[x20,#8]
    mrs x0,cntfrq_el0
    str w0,[x20,#12]
    /* Non-secure interface, PPI 30 stays disabled in OMIT_GIC arm. */
    mov w0,#1
    str w0,[x22]
    mov w0,#0xff
    str w0,[x22,#4]
    mov w0,#1
    str w0,[x21]
    dsb sy
    mrs x0,cntpct_el0
    str x0,[x20,#16]
    mov x1,#19200
    add x2,x0,x1
    msr cntp_cval_el0,x2
.ifdef OMIT_TIMER
    msr cntp_ctl_el0,xzr
.else
    mov x3,#1
    msr cntp_ctl_el0,x3
.endif
    isb
    /* Counter-only deadline; bounded by host regardless of guest progress. */
    add x2,x2,x1
1:  mrs x3,cntpct_el0
    cmp x3,x2
    b.lo 1b
    str x3,[x20,#24]
    mrs x0,cntp_ctl_el0
    str w0,[x20,#32]
    ldr w0,[x21,#0x200]
    str w0,[x20,#36]
    ldr w0,[x21,#0x100]
    str w0,[x20,#40]
    ldr w0,[x22,#0x18]
    str w0,[x20,#44]
    ldr w0,[x22,#0xc]
    str w0,[x20,#48]
    msr cntp_ctl_el0,xzr
    isb
    and w1,w0,#0x3ff
    cmp w1,#30
    b.ne 2f
    str w0,[x22,#0x10]
2:  dsb sy
    ldr w0,[x21,#0x200]
    str w0,[x20,#52]
    ldr w0,=0x54494d44
    str w0,[x20,#56]
    dsb sy
3:  b 3b
.ltorg
