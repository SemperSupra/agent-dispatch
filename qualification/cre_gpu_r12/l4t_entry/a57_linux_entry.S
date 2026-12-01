/* SPDX-License-Identifier: MIT */
/* Original DIAGNOSTIC AArch64 EL3 -> nonsecure EL2h kernel entry shim.
 * Source protocol: genuine GPL L4T Linux 4.9 Documentation/arm64/booting.txt
 * x0=DTB physical, x1-x3=0, DAIF masked, MMU off; Image at base+0x80000.
 * This is not a clone of NVIDIA signed firmware or a production bootloader.
 */
.arch armv8-a
.section .text
.balign 4
.global _start
.type _start, %function
_start:
    ldr x8, =0x8000a210
    ldr w9, =0xe3a0b001
    str w9, [x8]

    /* EL3->nonsecure EL2h with all interrupts masked */
    mov x9, #0x501
    msr scr_el3, x9
    mov x9, #0x3c9
    msr spsr_el3, x9
    adr x9, el2_entry
    msr elr_el3, x9
    isb
    eret

el2_entry:
    mrs x9, CurrentEL
    str w9, [x8, #4]
    ldr w9, =0xe2a0b002
    str w9, [x8, #8]

    /* Original Linux 4.9 AArch64 kernel-entry register contract */
    ldr x0, =0x88000000
    mov x1, xzr
    mov x2, xzr
    mov x3, xzr
    ldr x9, =0x80080000
.ifndef OMIT_KERNEL_BRANCH
    br x9
.endif
1:  b 1b
.ltorg
