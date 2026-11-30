/* Original synthetic BPMP execution witness for the QEMU Tegra X1 fork.
 * This code is NOT NVIDIA firmware and does not initialize real hardware.
 * The emulated BPMP is ARM7TDMI (ARMv4T).
 * It writes a bounded marker to emulated IRAM and loops.
 */
.syntax unified
.cpu arm7tdmi
.arm
.section .text.boot, "ax", %progbits
.global _start
.type _start, %function
_start:
    ldr r0, =0x40011000
    ldr r1, =0x4a464c31 /* ASCII "JFL1" in little endian */
    str r1, [r0]
1:  b 1b
.size _start, . - _start
