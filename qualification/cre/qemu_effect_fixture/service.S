/* Original fixed MIPS O32 fixture: overwrite eight bytes of an existing
 * disposable file. No libc, network, firmware, privileged operation or create. */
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
    li $a1, 1
    move $a2, $zero
    li $v0, 4005
    syscall
    bnez $a3, openfailed
    nop
    move $s0, $v0
    addiu $sp, $sp, -16
    li $t0, 0x41465445
    sw $t0, 0($sp)
    li $t0, 0x52212121
    sw $t0, 4($sp)
    move $a0, $s0
    move $a1, $sp
    li $a2, 8
    li $v0, 4004
    syscall
    bnez $a3, badwrite
    nop
    li $t0, 8
    bne $v0, $t0, badwrite
    nop
    move $s1, $zero
    b closefile
    nop
badwrite:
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
