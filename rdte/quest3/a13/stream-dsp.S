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
    if (!p0) jump poll
submit:
    r4 = memw(r3+#0)
    r5 = memw(r3+#4)
    r1 = memw(r3+#8)
    r2 = memw(r3+#12)
    r0 = add(r1,r2)
    memw(r3+#28) = r0
    memw(r3+#24) = r5
    memw(r3+#20) = r4
    memw(r3+#40) = r0
    memw(r3+#36) = r5
    memw(r3+#32) = r4
    memw(r7+#0) = r4
poll:
    r9 = memw(r3+#104)
    p0 = cmp.eq(r9,r11)
    if (!p0) jump next
    r9 = memw(r3+#120)
    p0 = cmp.eq(r9,r12)
    if (p0) jump poll
    r12 = r9
    r10 = asl(r9,#8)
    r10 = add(r10,r8)
    memw(r3+#124) = r10
    jump poll
next:
    r11 = r9
    r9 = memw(r3+#96)
    p0 = cmp.eq(r9,#4)
    if (!p0) jump submit
finished:
    jump finished
