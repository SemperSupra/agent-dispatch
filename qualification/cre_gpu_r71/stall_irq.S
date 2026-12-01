/* SPDX-License-Identifier: MIT */
/* R27-derived test-only secure setup, not historical TF-A or Linux.
   Experimental R70 stall input 157 maps to GIC INTID189, bank5 bit29. */
.arch armv8-a
.section .text
.balign 4
.global _start
_start:
    ldr x20,=0x8000a300
    ldr w0,=0x47505549
    str w0,[x20]
    mrs x0,CurrentEL
    str w0,[x20,#4]
    ldr x21,=0x50041000
    ldr x22,=0x50042000
    ldr x23,=0x57000000
    mov w0,#0x20000000
    str w0,[x21,#0x194]
    str w0,[x21,#0x294]
    ldr w1,[x21,#0x94]
    orr w1,w1,w0
    str w1,[x21,#0x94]
    mov w1,#0xa0
    strb w1,[x21,#0x4bd]
    mov w1,#1
    strb w1,[x21,#0x8bd]
    ldr w1,[x21,#0xc2c]
    bic w1,w1,#0x0c000000
    str w1,[x21,#0xc2c]
.ifndef OMIT_GIC
    str w0,[x21,#0x114]
.endif
    ldr w1,[x21,#0x114]
    str w1,[x20,#48]
    ldr w1,[x21,#0x94]
    str w1,[x20,#52]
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
    mov w0,#1
    str w0,[x22]
    mov w0,#0xff
    str w0,[x22,#4]
    mov w0,#1
    str w0,[x21]
    dsb sy
    ldr w0,[x23]
    str w0,[x20,#12]
    ldr w0,[x23,#0x2a00]
    str w0,[x20,#16]
.ifndef OMIT_MC_ENABLE
    mov w0,#1
    str w0,[x23,#0x140]
.endif
.ifndef OMIT_MC_MASK
    mov w0,#0x100
    str w0,[x23,#0x640]
.endif
.ifndef OMIT_FIFO
    mov w0,#0x40000000
    str w0,[x23,#0x2140]
.endif
.ifndef OMIT_TRIGGER
.ifdef UNSUPPORTED
    mov w0,#1
.else
    mov w0,#0
.endif
    str w0,[x23,#0x2274]
.endif
    dsb sy
    ldr w0,[x23,#0x2a00]
    str w0,[x20,#20]
    ldr w0,[x23,#0x100]
    str w0,[x20,#108]
    ldr w0,[x23,#0x2100]
    str w0,[x20,#112]
    ldr w0,[x23,#0x2284]
    str w0,[x20,#116]
    ldr w0,[x21,#0x214]
    str w0,[x20,#24]
    ldr w0,=0x41524d44
    str w0,[x20,#28]
    dsb sy
.ifndef OMIT_UNMASK
    msr daifclr,#2
    isb
.endif
wait_irq:
    ldr w0,[x20,#32]
    cbz w0,wait_irq
    ldr w0,[x23,#0x2a00]
    str w0,[x20,#56]
    ldr w0,[x21,#0x214]
    str w0,[x20,#60]
    ldr w0,[x21,#0x314]
    str w0,[x20,#64]
    ldr w0,=0x444f4e45
    str w0,[x20,#68]
    dsb sy
    msr daifset,#2
1:  b 1b
irq_handler:
    mov x10,x0
    mov x11,x1
    mov x12,x2
    mrs x0,elr_el1
    str x0,[x20,#72]
    mrs x0,spsr_el1
    str x0,[x20,#80]
    ldr w0,[x22,#0xc]
    and w1,w0,#0x3ff
    str w1,[x20,#36]
    cmp w1,#189
    b.ne unexpected
    mov w1,#2
    str w1,[x23,#0x2a00]
    dsb sy
    ldr w1,[x23,#0x2a00]
    str w1,[x20,#40]
    mov w1,#1
    str w1,[x23,#0x2a00]
    dsb sy
    ldr w1,[x23,#0x2a00]
    str w1,[x20,#44]
    ldr w1,[x23,#0x2100]
    str w1,[x20,#120]
    ldr w1,[x23,#0x100]
    str w1,[x20,#124]
    mov w1,#0x40000000
    str w1,[x23,#0x2100]
    dsb sy
    ldr w1,[x23,#0x2100]
    str w1,[x20,#128]
    ldr w1,[x23,#0x100]
    str w1,[x20,#132]
    str w0,[x22,#0x10]
    dsb sy
    ldr w1,[x20,#32]
    add w1,w1,#1
    str w1,[x20,#32]
    dsb sy
    mov x0,x10
    mov x1,x11
    mov x2,x12
    eret
unexpected:
    mrs x0,esr_el1
    str x0,[x20,#88]
    mrs x0,elr_el1
    str x0,[x20,#96]
    ldr w0,=0x45525221
    str w0,[x20,#104]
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
