/* SPDX-License-Identifier: MIT
 * Source-known public synthetic Linux MIPS o32 / MIPS32r2 test executable.
 * No C library, no private firmware. Expected stdout is one exact marker.
 */
.set noreorder
.set mips32r2
.text
.globl _start
.ent _start
_start:
    /* This MIPS32r2 instruction is not available to older MIPS32r1 CPUs. */
    lui   $t0, 0x1234
    ori   $t0, $t0, 0x5678
    wsbh  $t1, $t0
    /* Linux/MIPS o32 write(1, marker, marker_size). */
    li    $v0, 4004
    li    $a0, 1
    la    $a1, marker
    li    $a2, marker_end-marker
    syscall
    /* Linux/MIPS o32 exit(0). */
    li    $v0, 4001
    move  $a0, $zero
    syscall
.end _start

.data
marker:
    .ascii "CRE_QEMU_MIPS_O32_OK\n"
marker_end:
