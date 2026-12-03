package isa

import (
	"encoding/binary"
	"errors"
)

// DecodeFixtureQMD returns the first instruction address for a synthetic
// Maxwell Compute B QMD 1.7. Only a one-group, one-thread launch with no
// descriptor options is admitted. This is not a general QMD validator.
func DecodeFixtureQMD(descriptor []byte, programRegion uint64) (uint64, error) {
	if len(descriptor) != 256 {
		return 0, errors.New("expected a 256-byte QMD")
	}
	if descriptor[72] != 0x17 {
		return 0, errors.New("expected QMD version 1.7")
	}
	if binary.LittleEndian.Uint32(descriptor[48:]) != 1 ||
		binary.LittleEndian.Uint32(descriptor[52:]) != 0x00010001 ||
		binary.LittleEndian.Uint16(descriptor[74:]) != 1 ||
		binary.LittleEndian.Uint32(descriptor[76:]) != 0x00010001 {
		return 0, errors.New("expected one group of one thread")
	}

	// Build the accepted descriptor from the pinned field layout. Comparing
	// all bytes keeps unmodeled fields out of this single-instruction fixture.
	var admitted [256]byte
	copy(admitted[32:36], descriptor[32:36]) // Program offset.
	admitted[48], admitted[52], admitted[54] = 1, 1, 1
	admitted[72], admitted[74], admitted[76], admitted[78] = 0x17, 1, 1, 1
	if admitted != [256]byte(descriptor) {
		return 0, errors.New("unsupported QMD options")
	}

	const addressSpace = 1 << 40
	const bundleSize = 32
	offset := uint64(binary.LittleEndian.Uint32(descriptor[32:]))
	if programRegion >= addressSpace || programRegion%bundleSize != 0 ||
		offset%bundleSize != 0 || programRegion+offset > addressSpace-bundleSize {
		return 0, errors.New("program bundle is misaligned or outside the GPU address space")
	}
	return programRegion + offset + 8, nil // The scheduling word occupies slot zero.
}
