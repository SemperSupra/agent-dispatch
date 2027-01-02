/* Source-known freestanding Linux MIPS O32 read-only fixture.
 * No libc startup, floating point, networking, or proprietary code.
 */
    .set noreorder
    .text
    .globl _start
    .ent _start
_start:
    lw $t0, 0($sp)
    li $t1, 2
    bne $t0, $t1, badargs
    nop
    lw $a0, 8($sp)
    move $a1, $zero
    move $a2, $zero
    li $v0, 4005
    syscall
    bnez $a3, openfailed
    nop
    move $s0, $v0
    addiu $sp, $sp, -16
    move $a0, $s0
    move $a1, $sp
    li $a2, 8
    li $v0, 4003
    syscall
    bnez $a3, badread
    nop
    li $t0, 8
    bne $v0, $t0, badread
    nop
    lw $t0, 0($sp)
    li $t1, 0x4352452d
    bne $t0, $t1, badread
    nop
    lw $t0, 4($sp)
    li $t1, 0x51454d55
    bne $t0, $t1, badread
    nop
    move $s1, $zero
    b closefile
    nop
badread:
    li $s1, 8
closefile:
    move $a0, $s0
    li $v0, 4006
    syscall
    bnez $a3, badclose
    nop
    move $a0, $s1
    b done
    nop
openfailed:
    li $t0, 13
    beq $v0, $t0, denied
    nop
    li $t0, 2
    beq $v0, $t0, missing
    nop
    li $a0, 6
    b done
    nop
denied:
    li $a0, 5
    b done
    nop
missing:
    li $a0, 4
    b done
    nop
badargs:
    li $a0, 2
    b done
    nop
badclose:
    li $a0, 7
done:
    li $v0, 4001
    syscall
    break
    .end _start
