package isa

import (
	"bytes"
	"os"
	"testing"
)

// check_witness.py places this test next to an exact copy of the ISA model and
// the word and operand identities extracted from the compiler output.
func TestCompilerWitness(t *testing.T) {
	instruction, err := os.ReadFile("witness.iadd")
	if err != nil {
		t.Fatal(err)
	}
	operands, err := os.ReadFile("witness.registers")
	if err != nil || len(operands) != 3 {
		t.Fatalf("register identities: %v, error: %v", operands, err)
	}
	dst, left, right := operands[0], operands[1], operands[2]
	if len(instruction) != 8 || dst == 255 || left == 255 || right == 255 || left == right {
		t.Fatal("expected one instruction and distinct ordinary input registers")
	}
	refused := bytes.Clone(instruction)
	refused[2] ^= 0x01 // Change the predicate from unconditional PT to P6.
	for _, pair := range [][2]uint32{{0xffffffff, 2}, {3, 5}, {0, 0}, {0x7fffffff, 1}} {
		var before Registers
		before[left], before[right] = pair[0], pair[1]
		want := before
		want[dst] = uint32(uint64(pair[0]) + uint64(pair[1]))
		registers := before
		if err := ExecuteIADD(instruction, &registers); err != nil || registers != want {
			t.Fatalf("execution %08x + %08x = %08x, want %08x, error %v", pair[0], pair[1], registers[dst], want[dst], err)
		}
		registers = before
		if err := ExecuteIADD(refused, &registers); err == nil || registers != before {
			t.Fatalf("predicated variant must refuse without changing registers, error %v", err)
		}
	}
}
