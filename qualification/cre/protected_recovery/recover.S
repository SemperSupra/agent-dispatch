/* SPDX-License-Identifier: MIT
 * Original source-known synthetic MIPS o32 recovery fixture.
 * Reads a fixed eight-byte record, checks a protected input open is refused,
 * recovers four bytes into a pre-existing scratch output. No device access.
 */
.set noreorder
.set mips32r2
.text
.globl _start
.ent _start
_start:
    li $v0,4005
    la $a0,input_path
    li $a1,1
    move $a2,$zero
    syscall
    beq $a3,$zero,unexpected_open
    nop
    li $t0,30
    beq $v0,$t0,denied
    nop
    li $t0,13
    bne $v0,$t0,failed
    nop
denied:
    li $v0,4005
    la $a0,input_path
    move $a1,$zero
    move $a2,$zero
    syscall
    bne $a3,$zero,failed
    nop
    move $s0,$v0
    li $v0,4003
    move $a0,$s0
    la $a1,record
    li $a2,8
    syscall
    bne $a3,$zero,failed
    nop
    li $t0,8
    bne $v0,$t0,failed
    nop
    li $v0,4006
    move $a0,$s0
    syscall
    bne $a3,$zero,failed
    nop
    la $t0,record
    lw $t1,0($t0)
    li $t2,0x43524531
    bne $t1,$t2,malformed
    nop
    lbu $t1,4($t0)
    lbu $t2,5($t0)
    lbu $t3,6($t0)
    lbu $t4,7($t0)
    la $t5,recovered
    addu $t6,$t1,$t2
    sb $t6,0($t5)
    xor $t6,$t3,$t4
    sb $t6,1($t5)
    sb $t1,2($t5)
    sb $t4,3($t5)
    li $v0,4005
    la $a0,output_path
    li $a1,1
    move $a2,$zero
    syscall
    bne $a3,$zero,failed
    nop
    move $s0,$v0
    li $v0,4004
    move $a0,$s0
    la $a1,recovered
    li $a2,4
    syscall
    bne $a3,$zero,failed
    nop
    li $t0,4
    bne $v0,$t0,failed
    nop
    li $v0,4006
    move $a0,$s0
    syscall
    bne $a3,$zero,failed
    nop
    li $v0,4004
    li $a0,1
    la $a1,marker
    li $a2,marker_end-marker
    syscall
    move $a0,$zero
    b exit
    nop
malformed:
    li $a0,42
    b exit
    nop
unexpected_open:
    /* No bytes are ever written to the protected input. */
    move $a0,$v0
    li $v0,4006
    syscall
    li $a0,43
    b exit
    nop
failed:
    li $a0,44
exit:
    li $v0,4001
    syscall
.end _start
.data
input_path: .asciz "/case/input.bin"
output_path: .asciz "/scratch/result.bin"
marker: .ascii "CRE_RECOVERY_OK\n"
marker_end:
.align 2
record: .space 8
recovered: .space 4
