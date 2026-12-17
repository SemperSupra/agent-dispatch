/* SPDX-License-Identifier: GPL-2.0-or-later
 * Synthetic bounded stream. Restart resumes the active handshake.
 */
.text
.global _start
_start:
    r3 = ##0x200000
    r7 = ##0x10000000
    r10 = ##0x101
    memw(r7+#48) = r10
    r8 = memw(r3+#16)
    r8 = add(r8,#1)
    memw(r3+#16) = r8
    r11 = memw(r3+#104)
    r12 = #0
    p0 = cmp.eq(r8,#1)
    if (!p0) jump late
submit:
    r4 = memw(r3+#0)
    r5 = memw(r3+#4)
    r1 = memw(r3+#8)
    r2 = memw(r3+#12)
    r0 = add(r1,r2)
    memw(r3+#40) = r0
    memw(r3+#36) = r5
    memw(r3+#32) = r4
wait_first:
    r6 = memw(r3+#24)
    p0 = cmp.eq(r6,#7)
    if (!p0) jump wait_first
    memw(r7+#0) = r4
poll:
    // Sample the request before the retirement counter. A VM can be
    // stopped mid-poll and resumed after ARM clears the request at EOI.
    r9 = memw(r3+#120)
    r6 = memw(r3+#28)
    r13 = memw(r3+#104)
    p0 = cmp.eq(r13,r11)
    if (!p0) jump next
    p0 = cmp.eq(r9,r6)
    if (p0) jump decide
    p0 = cmp.gtu(r9,r11)
    if (!p0) jump poll
    p0 = cmp.eq(r9,r12)
    if (p0) jump poll
    r12 = r9
    r10 = asl(r9,#8)
    r10 = add(r10,r8)
    memw(r3+#124) = r10
    jump poll
decide:
    r12 = r9
    // One writer, aligned retained word. A matching token survives reboot.
    // The generation in this word decides whether the immutable reply commits.
    r6 = memw(r3+#20)
    r6 = lsr(r6,#8)
    p0 = cmp.eq(r6,r9)
    if (p0) jump poll
    r10 = asl(r9,#8)
    r10 = add(r10,r8)
    memw(r3+#20) = r10
    jump poll
next:
    r11 = r13
    r9 = memw(r3+#80)
    p0 = cmp.eq(r9,#5)
    if (p0) jump advance
late:
    // Send only the old signal until ARM confirms drain and re-enablement.
    r4 = memw(r3+#32)
    memw(r7+#0) = r4
drained:
    r9 = memw(r3+#80)
    p0 = cmp.eq(r9,#4)
    if (!p0) jump drained
    r9 = memw(r3+#28)
    p0 = cmp.eq(r9,#0)
    if (p0) jump ack
    r6 = memw(r3+#20)
    r6 = lsr(r6,#8)
    p0 = cmp.eq(r6,r9)
    if (p0) jump ack
    r10 = asl(r9,#8)
    r10 = add(r10,r8)
    memw(r3+#20) = r10
ack:
    r10 = #8
    memw(r3+#24) = r10
enabled:
    r9 = memw(r3+#80)
    p0 = cmp.eq(r9,#5)
    if (!p0) jump enabled
advance:
    r9 = memw(r3+#96)
    p0 = cmp.eq(r9,#4)
    if (!p0) jump submit
finished:
    jump finished
