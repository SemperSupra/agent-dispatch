package isa

import (
	"encoding/binary"
	"testing"
)

func TestExecuteIADD(t *testing.T) {
	// IADD R1, R2, R3, independently assembled with pinned MaxAs.
	instruction := []byte{0x01, 0x02, 0x37, 0, 0, 0, 0x10, 0x5c}
	var registers Registers
	registers[1], registers[2], registers[3] = 99, 0xffffffff, 2
	want := registers
	want[1] = uint32((uint64(registers[2]) + uint64(registers[3])) % (1 << 32))
	if err := ExecuteIADD(instruction, &registers); err != nil || registers != want {
		t.Fatalf("got destination %d and error %v, want destination %d and no other writes", registers[1], err, want[1])
	}
	instruction[0] = 2 // Write to the same register used for the left operand.
	if err := ExecuteIADD(instruction, &registers); err != nil || registers[2] != 1 {
		t.Fatalf("aliased destination = %d, error = %v", registers[2], err)
	}
}

func TestExecuteIADDRejectsUnsupportedWordsWithoutEffects(t *testing.T) {
	for _, word := range []uint64{
		0, 0xffffffffffffffff,
		0x4c10000000370201, // Constant-buffer form.
		0x3810000000270201, // IADD R1, R2, 0x2, assembled with MaxAs.
		0x5c10000000300201, // P0 instead of PT.
		0x5c100000003f0201, // Negated PT.
		0x5c14000000370201, // Saturation.
		0x5c10800000370201, // Condition-code write.
		0x5c10080000370201, // Carry-in.
		0x5c12000000370201, // Negate first operand.
		0x5c100000003702ff, // RZ destination.
		0x5c1000000ff70201, // RZ source.
	} {
		var instruction [8]byte
		binary.LittleEndian.PutUint64(instruction[:], word)
		before := Registers{1: 17, 2: 29, 3: 37}
		after := before
		if err := ExecuteIADD(instruction[:], &after); err == nil || after != before {
			t.Errorf("word %016x: error = %v, unchanged = %v", word, err, after == before)
		}
	}
}

func TestExecuteIADDRejectsInvalidInput(t *testing.T) {
	var registers Registers
	for _, size := range []int{0, 7, 9, 32} {
		if err := ExecuteIADD(make([]byte, size), &registers); err == nil {
			t.Errorf("accepted %d bytes", size)
		}
	}
	if err := ExecuteIADD(make([]byte, 8), nil); err == nil {
		t.Error("accepted a nil register file")
	}
}
