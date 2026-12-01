/* SPDX-License-Identifier: MIT */
/* Derived from the qualified original R25 timer diagnostic. Disposable
 * T210 QEMU only: observe actual EL1 IRQ, IAR/EOI, ERET and WFI return. */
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
    adr x0,vectors
    msr vbar_el1,x0
    isb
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
    ldr x1,=19200000
    add x2,x0,x1
    msr cntp_cval_el0,x2
.ifdef OMIT_TIMER
    msr cntp_ctl_el0,xzr
.else
    mov x3,#1
    msr cntp_ctl_el0,x3
.endif
    isb
    adr x0,after_wfi
    str x0,[x20,#64]
    ldr w0,=0x57464931
    str w0,[x20,#72]
    dsb sy
.ifndef OMIT_UNMASK
    msr daifclr,#2
.endif
wait_irq:
    wfi
after_wfi:
    ldr w0,[x20,#76]
    cbz w0,wait_irq
    ldr w0,[x20,#80]
    cmp w0,#30
    b.ne stop
    mrs x0,cntpct_el0
    str x0,[x20,#24]
    ldr w0,[x21,#0x200]
    str w0,[x20,#52]
    ldr w0,=0x54494d44
    str w0,[x20,#56]
    dsb sy
stop:
    msr daifset,#2
1:  b 1b

/* Current EL using SP_EL1 IRQ vector. This freestanding test needs no stack. */
irq_handler:
    mrs x0,elr_el1
    str x0,[x20,#88]
    mrs x0,spsr_el1
    str x0,[x20,#96]
    mrs x0,cntp_ctl_el0
    str w0,[x20,#32]
    ldr w0,[x22,#0xc]
    and w1,w0,#0x3ff
    str w1,[x20,#80]
    cmp w1,#30
    b.ne unexpected
    msr cntp_ctl_el0,xzr
    isb
    str w0,[x22,#0x10]
    dsb sy
    ldr w0,[x20,#76]
    add w0,w0,#1
    str w0,[x20,#76]
    dsb sy
    eret
unexpected:
    mrs x0,esr_el1
    str x0,[x20,#104]
    mrs x0,elr_el1
    str x0,[x20,#112]
    ldr w0,=0x45525221
    str w0,[x20,#120]
    dsb sy
2:  b 2b
.ltorg
.balign 2048
vectors:
.rept 5
    b unexpected
    .space 124
.endr
    b irq_handler
    .space 124
.rept 10
    b unexpected
    .space 124
.endr
