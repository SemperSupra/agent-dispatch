/* SPDX-License-Identifier: GPL-2.0-or-later
 * Synthetic QEMU EL1h. The main thread polls only the DSP boot counter.
 * The IRQ handler owns x8..x17 and is the only consumer of replies.
 */
.text
.global _start
_start:
    msr daifset, #0xf
    msr spsel, #1
    mov x20, #0x40200000       // shared mailbox
    mov x21, #0x17200000       // E4 GICD
    mov x22, #0x17260000       // E4 GICR
    mov x23, #0x09000000       // virt PL011
    adr x0, vectors
    msr vbar_el1, x0
    isb

    str wzr, [x22, #0x14]
1:  ldr w0, [x22, #0x14]
    tbnz w0, #2, 1b
    mov w0, #0x12
    str w0, [x21]              // affinity routing, group 1
    mov w0, #2
    str w0, [x21, #0x184]      // disable SPI 1 for setup
    str w0, [x21, #0x84]       // INTID 33 in group 1
    str xzr, [x21, #0x6108]    // IROUTER33, affinity 0
    mov w1, #0x80
    strb w1, [x21, #0x421]
    mov w1, #0x201
    str w1, [x23, #0x30]       // RXE | UARTEN, no transmitter
    mov w1, #0x10
    str w1, [x23, #0x38]       // RX interrupt only
    str w0, [x21, #0x104]
    dsb sy
    mov x0, #1
    msr icc_sre_el1, x0
    isb
    mov x1, #0xff
    msr icc_pmr_el1, x1
    msr icc_igrpen1_el1, x0
    isb

    str w0, [x20, #44]         // expected epoch 1
    mov w1, #7
    str w1, [x20, #4]          // sequence reused across reset
    mov w1, #9
    mov w2, #23
    stp w1, w2, [x20, #8]
    dmb sy
    str w0, [x20]
    // Keep IRQ masked until the new DSP boot is visible.
    dsb sy
    str w0, [x20, #80]
boot_wait:
    ldr w1, [x20, #16]
    cmp w1, #2
    b.lo boot_wait
    b.ne fault
    str w1, [x20, #44]
    dmb sy
    str w1, [x20, #116]        // generation advanced
    dsb sy
    msr daifclr, #2
    isb
idle:
    wfi
    b idle

.balign 2048
vectors:
.rept 5
    b fault
    .balign 128
.endr
    b irq                      // current EL, SPx, IRQ
    .balign 128
.rept 10
    b fault
    .balign 128
.endr
fault:
    msr daifset, #0xf
    mov w8, #1
    str w8, [x20, #60]
    dsb sy
    b idle

irq:
    // Preserve the generation observed before the first IAR read.
    ldr w9, [x20, #84]
    cbnz w9, acknowledge
    ldr w9, [x20, #16]
    str w9, [x20, #120]
    ldr w9, [x20, #44]
    str w9, [x20, #124]
    dsb sy
acknowledge:
    mrs x8, icc_iar1_el1
    str w8, [x20, #88]
    ldr w9, [x20, #84]
    add w9, w9, #1
    str w9, [x20, #84]
    cmp w8, #33
    b.ne fault
    ldr w9, [x21, #0x304]
    str w9, [x20, #108]        // GICD_ISACTIVER1 during service
    tbz w9, #1, fault
    ldr w9, [x23, #0x40]
    str w9, [x20, #112]        // MIS before draining DR
    cmp w9, #0x10
    b.ne fault
    ldr w9, [x23]
    str w9, [x20, #92]
    dmb sy
    ldr w10, [x20, #32]        // published response epoch
    cmp w9, w10
    b.ne fault
    dmb sy
    ldp w11, w12, [x20, #36]
    cmp w11, #7
    b.ne fault
    ldr w13, [x20, #44]
    cmp w13, #2
    b.ne fault
    cmp w10, w13
    b.eq fresh
    cmp w10, #1
    b.ne fault
    cmp w12, #32
    b.ne fault
    stp w10, w12, [x20, #64]
    ldr w14, [x20, #48]
    add w14, w14, #1
    str w14, [x20, #48]
    cmp w14, #1
    b.ne eoi                   // never issue the fresh request twice
    mov w15, #100
    mov w16, #21
    stp w15, w16, [x20, #8]
    dmb sy
    str w13, [x20]             // epoch 2, same sequence
    b eoi
fresh:
    ldr w14, [x20]
    cmp w14, w10
    b.ne fault
    cmp w12, #121
    b.ne fault
    ldr w14, [x20, #96]
    cbnz w14, duplicate
    str w12, [x20, #56]
    str w10, [x20, #52]
    mov w14, #1
    str w14, [x20, #96]
    b eoi
duplicate:
    ldr w14, [x20, #100]
    add w14, w14, #1
    str w14, [x20, #100]
eoi:
    dsb sy
    msr icc_eoir1_el1, x8
    isb
    ldr w14, [x20, #104]
    add w14, w14, #1
    str w14, [x20, #104]
    dsb sy
    eret
