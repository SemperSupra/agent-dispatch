package isa

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestRunComputeFixture(t *testing.T) {
	const base = 0x8001020000
	const program = base + 0x100
	const data = base + 0x200
	packets := [12]byte{0xad, 0x40, 0x01, 0x20, 0x00, 0x02, 0x01, 0x80, 0xaf, 0x40, 0x03, 0x80}
	memory := make([]byte, 0x220)
	memory[32], memory[48], memory[52], memory[54] = 0x20, 1, 1, 1
	memory[72], memory[74], memory[76], memory[78] = 0x17, 1, 1, 1
	copy(memory[0x128:], []byte{0x01, 0x02, 0x37, 0, 0, 0, 0x10, 0x5c})
	copy(memory[0x200:], []byte{0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0xfe, 0xca, 0xef, 0xbe})

	t.Run("writes only the computed output", func(t *testing.T) {
		for _, right := range []uint32{2, 7} {
			actual := bytes.Clone(memory)
			binary.LittleEndian.PutUint32(actual[0x204:], right)
			want := bytes.Clone(actual)
			want[0x208], want[0x209], want[0x20a], want[0x20b] = byte(right-1), 0, 0, 0
			if err := RunComputeFixture(packets[:], 2, actual, base, program, data); err != nil || !bytes.Equal(actual, want) {
				t.Fatalf("operand %d: output %x, error %v", right, actual[0x208:0x20c], err)
			}
		}
	})

	for _, control := range []struct {
		name    string
		mutate  func([]byte, []byte)
		program uint64
		data    uint64
	}{
		{"plain PCAS B", func(packet, _ []byte) { packet[8] = 0xae }, program, data},
		{"unmapped QMD", func(packet, _ []byte) { packet[4] = 3 }, program, data},
		{"bad QMD version", func(_, image []byte) { image[72] = 0x16 }, program, data},
		{"unsupported opcode", func(_, image []byte) { image[0x12f] = 0 }, program, data},
		{"unmapped bundle", nil, base + 0x220, data},
		{"unmapped output", nil, program, base + 0x218},
		{"overlap with descriptor", nil, program, base + 32},
		{"overlap with program", nil, program, program + 32},
	} {
		t.Run(control.name, func(t *testing.T) {
			packet, actual := packets, bytes.Clone(memory)
			if control.mutate != nil {
				control.mutate(packet[:], actual)
			}
			before := bytes.Clone(actual)
			err := RunComputeFixture(packet[:], 2, actual, base, control.program, control.data)
			if err == nil || !bytes.Equal(actual, before) {
				t.Fatalf("error = %v, memory unchanged = %v", err, bytes.Equal(actual, before))
			}
		})
	}
}
