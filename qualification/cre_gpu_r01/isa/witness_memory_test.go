package isa

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestRunWitnessMemorySlice(t *testing.T) {
	const base = (1 << 40) - 20
	code := make([]byte, 0x38)
	binary.LittleEndian.PutUint64(code[0x10:], 0xeed4200000070002)
	binary.LittleEndian.PutUint64(code[0x18:], 0xeed4200000470003)
	binary.LittleEndian.PutUint64(code[0x28:], 0x5c10000000370202)
	binary.LittleEndian.PutUint64(code[0x30:], 0xeedc200000870002)
	before := bytes.Repeat([]byte{0xa5}, 20)
	for _, pair := range [][2]uint32{{0xffffffff, 2}, {7, 2}, {7, 4}} {
		memory := bytes.Clone(before)
		binary.LittleEndian.PutUint32(memory[4:], pair[0])
		binary.LittleEndian.PutUint32(memory[8:], pair[1])
		want := bytes.Clone(memory)
		binary.LittleEndian.PutUint32(want[12:], uint32((uint64(pair[0])+uint64(pair[1]))%(1<<32)))
		if err := RunWitnessMemorySlice(code, memory, base, base+4); err != nil || !bytes.Equal(memory, want) {
			t.Fatalf("operands %#v: memory %x, expected %x, error %v", pair, memory, want, err)
		}
	}

	for _, bit := range []int{0x10*8 + 45, 0x18*8 + 20, 0x28*8 + 16, 0x30*8 + 48} {
		mutated := bytes.Clone(code)
		mutated[bit/8] ^= 1 << (bit % 8)
		memory := bytes.Clone(before)
		if err := RunWitnessMemorySlice(mutated, memory, base, base+4); err == nil || !bytes.Equal(memory, before) {
			t.Fatalf("mutation at bit %d: error %v, memory changed %v", bit, err, !bytes.Equal(memory, before))
		}
	}
	for _, address := range []uint64{base - 4, base + 1, base + 12, 1 << 40} {
		memory := bytes.Clone(before)
		if err := RunWitnessMemorySlice(code, memory, base, address); err == nil || !bytes.Equal(memory, before) {
			t.Fatalf("invalid address %#x: error %v, memory changed %v", address, err, !bytes.Equal(memory, before))
		}
	}
}
