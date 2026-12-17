/* SPDX-License-Identifier: GPL-2.0-or-later
 * Synthetic QEMU EL1h. No reset hint. Bounded single-flight watchdog.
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
    str w0, [x20, #80]
    dsb sy
    mrs x24, cntpct_el0
    mrs x25, cntfrq_el0
    add x25, x25, x25, lsl #1
    msr daifclr, #2
    isb
    // First publication is staged before the device signals. A missing
    // signal must be detectable even when no IRQ handler has ever run.
watch:
    ldr w1, [x20, #96]
    cmp w1, #4
    b.eq idle
    ldr w1, [x20, #24]
    cbnz w1, check_time
    ldr w1, [x20, #32]
    cbz w1, check_time
    mov w1, #7
    str w1, [x20, #24]
check_time:
    mrs x2, cntpct_el0
    add x3, x24, x25
    cmp x2, x3
    b.lo watch
    msr daifset, #2
    isb
    mrs x2, cntpct_el0
    add x3, x24, x25
    cmp x2, x3
    b.hs isolate
    msr daifclr, #2
    b watch
isolate:
    mov w1, #2
    str w1, [x21, #0x184]
    dsb sy
    ldr w2, [x20, #28]
    cbz w2, terminal
    mov w1, #3                 // unresolved commit, never replay
terminal:
    str w1, [x20, #80]         // 2 = uncommitted, 3 = unknown
    msr daifclr, #2
    isb
    // Independent CPU work, outside the accelerator completion counters.
    mov w1, #100
    mov w2, #0
local_work:
    add w3, w1, #23
    add w2, w2, w3
    add w1, w1, #1
    cmp w1, #104
    b.lo local_work
    sub w1, w1, #100
    stp w1, w2, [x20, #64]
    dsb sy
late:
    // The disabled SPI cannot wake WFI. Drain the stale byte by polling.
    ldr w1, [x23, #0x40]
    tbz w1, #4, late
    ldr w1, [x23]
    ldr w2, [x20, #32]
    cmp w1, w2
    b.ne fault
    dsb sy
    mov w1, #2
    str w1, [x21, #0x284]
    dsb sy
    bl quiet
    mov w1, #4
    str w1, [x20, #80]
wait_ack:
    ldr w1, [x20, #24]
    cmp w1, #8
    b.ne wait_ack
    dmb sy
    ldr w3, [x20, #16]
    cbz w3, fault
    ldr w4, [x20, #28]
    cbz w4, rearm
    ldr w5, [x20, #20]
    lsr w6, w5, #8
    cmp w6, w4
    b.ne wait_ack
    and w5, w5, #255
    cmp w5, w3
    b.hi fault
    ldr w6, [x20, #32]
    cmp w5, w6
    b.lo fault
    str w5, [x20, #116]
    str wzr, [x20, #28]
    b.eq committed
    mov w1, #1
    str w1, [x20, #48]
    b rearm
committed:
    // Original token committed. Validate immutable sequence and payload.
    ldp w4, w5, [x20, #36]
    ldr w6, [x20, #4]
    cmp w4, w6
    b.ne fault
    ldp w6, w7, [x20, #8]
    add w7, w6, w7
    cmp w5, w7
    b.ne fault
    ldr w1, [x20, #32]
    stp w1, w5, [x20, #52]
    mov w1, #1
    str w1, [x20, #96]
    add w4, w4, #1
    add w6, w6, #1
    stp w4, w6, [x20, #4]
rearm:
    str w3, [x20]
    str w3, [x20, #44]
    mov w1, #7
    str w1, [x20, #24]
    bl quiet
    mov w1, #2
    str w1, [x21, #0x104]
    dsb sy
    isb
    ldr w1, [x21, #0x104]
    tbz w1, #1, fault
    mrs x24, cntpct_el0
    mov w1, #5
    dmb sy
    str w1, [x20, #80]
    b watch
quiet:
    ldr w1, [x23, #0x40]
    cbnz w1, fault
    ldr w1, [x23, #0x18]
    tbz w1, #4, fault
    ldr w1, [x21, #0x204]
    tbnz w1, #1, fault
    ldr w1, [x21, #0x304]
    tbnz w1, #1, fault
    ret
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
    ldr w14, [x20, #4]
    cmp w11, w14
    b.ne fault
    ldp w14, w15, [x20, #8]
    add w14, w14, w15
    cmp w12, w14
    b.ne fault
    ldr w9, [x20, #28]
    cbnz w9, await_decision    // resume an unresolved attempt without reissuing
    // Unique attempt token. Only the prepare phase can be abandoned.
    ldr w9, [x20, #84]
    dmb sy
    str w9, [x20, #120]
    mov w16, #2
deadline:
    mrs x14, cntpct_el0
    mrs x15, cntfrq_el0
    add x15, x14, x15
prepare:
    ldr w13, [x20, #124]
    lsr w14, w13, #8
    cmp w14, w9
    b.eq request_commit
    mrs x14, cntpct_el0
    cmp x14, x15
    b.lo prepare
    ldr w14, [x20, #100]
    add w14, w14, #1
    str w14, [x20, #100]
    subs w16, w16, #1
    b.ne deadline
    b eoi                      // no decision requested, retry same payload on return
request_commit:
    dmb sy
    str w9, [x20, #28]
await_decision:
    mrs x14, cntpct_el0
    mrs x15, cntfrq_el0
    add x15, x14, x15, lsl #1
decision:
    ldr w13, [x20, #20]
    lsr w14, w13, #8
    cmp w14, w9
    b.eq resolve
    mrs x14, cntpct_el0
    cmp x14, x15
    b.lo decision
    ldr w14, [x20, #100]
    add w14, w14, #1
    str w14, [x20, #100]
    b eoi                      // retain the token, never submit twice
resolve:
    str wzr, [x20, #28]
    dmb sy
    and w13, w13, #255
    cbz w13, fault
    ldr w14, [x20, #16]
    cmp w13, w14
    b.hi fault
    str w14, [x20]
    str w14, [x20, #44]
    str w13, [x20, #116]
    cmp w10, w13
    b.eq fresh
    b.hi fault
    stp w10, w12, [x20, #64]
    ldr w14, [x20, #48]
    add w14, w14, #1
    str w14, [x20, #48]
    b eoi
fresh:
    str w12, [x20, #56]
    str w10, [x20, #52]
    ldr w14, [x20, #96]
    add w14, w14, #1
    str w14, [x20, #96]
    cmp w14, #4
    b.eq eoi
    add w11, w11, #1
    str w11, [x20, #4]
    ldr w14, [x20, #8]
    add w14, w14, #1
    str w14, [x20, #8]
eoi:
    dsb sy
    msr icc_eoir1_el1, x8
    isb
    ldr w14, [x20, #104]
    add w14, w14, #1
    str w14, [x20, #104]
    dsb sy
    mrs x24, cntpct_el0
    eret
