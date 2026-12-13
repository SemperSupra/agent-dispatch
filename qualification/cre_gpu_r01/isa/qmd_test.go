package isa

import "testing"

func TestDecodeFixtureQMD(t *testing.T) {
	descriptor := [256]byte{
		32: 0x60,            // Program offset.
		48: 1, 52: 1, 54: 1, // Grid dimensions.
		72: 0x17,
		74: 1, 76: 1, 78: 1, // Thread dimensions.
	}
	const region = 0x8001020000
	if address, err := DecodeFixtureQMD(descriptor[:], region); err != nil || address != 0x8001020068 {
		t.Fatalf("instruction address = %#x, error = %v", address, err)
	}
	if address, err := DecodeFixtureQMD(descriptor[:], (1<<40)-0x80); err != nil || address != (1<<40)-24 {
		t.Fatalf("last bundle instruction address = %#x, error = %v", address, err)
	}
	for _, index := range []int{0, 32, 48, 52, 54, 72, 73, 74, 76, 78, 255} {
		bad := descriptor
		bad[index] ^= 1
		if address, err := DecodeFixtureQMD(bad[:], region); address != 0 || err == nil {
			t.Errorf("accepted mutation at byte %d, address %#x", index, address)
		}
	}
	for _, badRegion := range []uint64{region + 1, (1 << 40) - 0x60, 1 << 40, ^uint64(0)} {
		if address, err := DecodeFixtureQMD(descriptor[:], badRegion); address != 0 || err == nil {
			t.Errorf("accepted invalid region %#x, address %#x", badRegion, address)
		}
	}
	if address, err := DecodeFixtureQMD(descriptor[:255], region); address != 0 || err == nil {
		t.Fatal("accepted truncated descriptor")
	}
}
