/* SPDX-License-Identifier: GPL-2.0-or-later
 * One synthetic EL1h CPU. QTest may advance only the control word at +0.
 * Sensor words +4..+44 are exclusively written by the guest.
 */
.section .text
.global _start
.macro notify char
    dsb sy
    mov w9, #\char
    str w9, [x23]
    dsb sy
.endm
.macro gate value
1:  ldr w9, [x20]
    cmp w9, #\value
    b.ne 1b
    dmb sy
.endm
_start:
    msr daifset, #0xf
    msr spsel, #1
    mov x20, #0x41000000
    mov x23, #0x09000000
    mov x21, #GICD
    mov x22, #GICR
    add x24, x22, #0x10, lsl #12
    mov w25, #0x40000000
    stp xzr, xzr, [x20]
    stp xzr, xzr, [x20, #16]
    stp xzr, xzr, [x20, #32]
    mrs x0, CurrentEL
    str w0, [x20, #4]
    mrs x0, cntfrq_el0
    str w0, [x20, #8]
    adr x0, vectors
    msr vbar_el1, x0
    isb
    str wzr, [x22, #0x14]
1:  ldr w0, [x22, #0x14]
    tbnz w0, #2, 1b
    mov w0, #0x12
    str w0, [x21]
    str w25, [x24, #0x180]
    str w25, [x24, #0x80]
    mov w0, #0x80
    strb w0, [x24, #0x41e]
    dsb sy
    mov x0, #1
    msr icc_sre_el1, x0
    isb
    mov x0, #0xff
    msr icc_pmr_el1, x0
    mov x0, #1
    msr icc_igrpen1_el1, x0
    isb
    msr daifclr, #2
    notify 66  // B, baseline with PPI disabled
    gate 1
    mov x0, #19200
    msr cntp_tval_el0, x0
    mov x0, #1
    msr cntp_ctl_el0, x0
    isb
2:  mrs x0, cntp_ctl_el0
    tbz w0, #2, 2b
    str w0, [x20, #12]
    ldr w0, [x24, #0x200]
    str w0, [x20, #16]
    notify 77  // M, expired but not enabled in the GIC
    gate 2
    str w25, [x24, #0x100]
    dsb sy
    isb
3:  ldr w0, [x20, #36]
    cbz w0, 3b
    ldr w0, [x24, #0x300]
    str w0, [x20, #40]
    ldr w0, [x24, #0x200]
    str w0, [x20, #44]
    notify 69  // E, returned from exception
4:  wfi
    b 4b

.balign 2048
vectors:
.rept 5
    b unexpected
    .balign 128
.endr
    b irq
    .balign 128
.rept 10
    b unexpected
    .balign 128
.endr
unexpected:
    notify 88
    b unexpected_wait
unexpected_wait:
    wfi
    b unexpected_wait
irq:
    mrs x10, icc_iar1_el1
    str w10, [x20, #20]
    ldr w11, [x20, #24]
    add w11, w11, #1
    str w11, [x20, #24]
    ldr w11, [x24, #0x300]
    str w11, [x20, #28]
    mrs x11, cntp_ctl_el0
    str w11, [x20, #32]
    notify 65  // A, after acknowledge and before EOI
    gate 3
    msr cntp_ctl_el0, xzr
    isb
    dsb sy
    msr icc_eoir1_el1, x10
    isb
    mov w11, #1
    str w11, [x20, #36]
    eret
