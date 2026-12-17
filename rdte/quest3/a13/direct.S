/* SPDX-License-Identifier: GPL-2.0-or-later
 * Guest-driven variant. No external transmission or computation grants.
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
    p0 = cmp.eq(r8,#2)
    if (p0) jump restart
first:
    r4 = memw(r3+#0)
    p0 = cmp.eq(r4,#1)
    if (!p0) jump first
    r5 = memw(r3+#4)
    r1 = memw(r3+#8)
    r2 = memw(r3+#12)
    r0 = add(r1,r2)
    memw(r3+#28) = r0
    memw(r3+#24) = r5
    memw(r3+#20) = r4
held:
    jump held
restart:
    r4 = memw(r3+#20)
    r5 = memw(r3+#24)
    r0 = memw(r3+#28)
    memw(r3+#40) = r0
    memw(r3+#36) = r5
    memw(r3+#32) = r4
wait_epoch:
    r9 = memw(r3+#116)
    p0 = cmp.eq(r9,#2)
    if (!p0) jump wait_epoch
    memw(r7+#0) = r4
wait_refusal:
    r9 = memw(r3+#104)
    p0 = cmp.eq(r9,#1)
    if (!p0) jump wait_refusal
fresh:
    r4 = memw(r3+#0)
    p0 = cmp.eq(r4,#2)
    if (!p0) jump fresh
    r5 = memw(r3+#4)
    r1 = memw(r3+#8)
    r2 = memw(r3+#12)
    r0 = add(r1,r2)
    memw(r3+#40) = r0
    memw(r3+#36) = r5
    memw(r3+#32) = r4
    memw(r7+#0) = r4
wait_acceptance:
    r9 = memw(r3+#104)
    p0 = cmp.eq(r9,#2)
    if (!p0) jump wait_acceptance
    memw(r7+#0) = r4
finished:
    jump finished
