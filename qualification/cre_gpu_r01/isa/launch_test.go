package isa

import "testing"

func TestDecodeComputeLaunch(t *testing.T) {
	// Increasing PCAS A with one argument, then inline signaling PCAS B.
	// Subchannel 2 is prebound by the fixture. The argument's high bit
	// checks that the shifted address is reconstructed at 40-bit width.
	packets := [12]byte{0xad, 0x40, 0x01, 0x20, 0x03, 0x02, 0x01, 0x80, 0xaf, 0x40, 0x03, 0x80}
	address, err := DecodeComputeLaunch(packets[:], 2)
	if err != nil || address != 0x8001020300 {
		t.Fatalf("QMD address = %#x, error = %v", address, err)
	}

	for _, control := range []struct {
		name   string
		offset int
		value  byte
	}{
		{"plain PCAS B", 8, 0xae},
		{"different subchannel", 9, 0x60},
		{"invalidate only", 10, 0x01},
		{"schedule only", 10, 0x02},
		{"non-inline signaling", 11, 0x20},
		{"reserved method bit", 9, 0x50},
		{"wrong PCAS A argument count", 2, 0x02},
	} {
		t.Run(control.name, func(t *testing.T) {
			modified := packets
			modified[control.offset] = control.value
			address, err := DecodeComputeLaunch(modified[:], 2)
			if err == nil || address != 0 {
				t.Fatalf("refused packet yielded address %#x and error %v", address, err)
			}
		})
	}
	for _, input := range [][]byte{packets[:8], append(packets[:], 0, 0, 0, 0)} {
		if address, err := DecodeComputeLaunch(input, 2); address != 0 || err == nil {
			t.Fatalf("accepted invalid sequence length %d", len(input))
		}
	}
	if address, err := DecodeComputeLaunch(packets[:], 8); address != 0 || err == nil {
		t.Fatal("accepted an invalid compute subchannel")
	}
}
