/* SPDX-License-Identifier: MIT */
/* Original diagnostic A57 entry at EL3: enter nonsecure EL2h via ERET.
 * External QMP must observe an ARM64 store AND CurrentEL (0x8).
 * NOT NVIDIA firmware, Linux, EL2/GIC complete, or secure boot parity.
 */
.arch armv8-a
.section .text
.balign 4
.global _start
.type _start, %function
_start:
    ldr x0, =0x8000a204
    /* SCR_EL3: RW=1 AArch64 lower EL, HCE=1, NS=1. */
    mov x1, #0x501
    msr scr_el3, x1
    /* SPSR_EL3: DAIF masked, target EL2h */
    mov x1, #0x3c9
    msr spsr_el3, x1
    adr x1, el2_entry
    msr elr_el3, x1
    isb
.ifndef OMIT_ERET
    eret
.endif
1:  b 1b

el2_entry:
    mrs x2, CurrentEL
    str w2, [x0, #4]
    ldr w1, =0xc0fe0123
    str w1, [x0]
2:  b 2b
.ltorg
