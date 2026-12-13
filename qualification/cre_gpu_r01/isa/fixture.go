package isa

import (
	"encoding/binary"
	"errors"
)

// RunComputeFixture resolves a launch in a contiguous in-memory GPU address
// range. Its data record contains two little-endian operands for R2 and R3 and
// an output word that receives the instruction's destination register. The
// fixture performs a single instruction and writes only on success.
func RunComputeFixture(packets []byte, subchannel uint8, memory []byte, base, programRegion, dataAddress uint64) error {
	const addressSpace = 1 << 40
	if base >= addressSpace || uint64(len(memory)) > addressSpace-base {
		return errors.New("fixture memory is outside the GPU address space")
	}
	qmdAddress, err := DecodeComputeLaunch(packets, subchannel)
	if err != nil {
		return err
	}
	descriptor := memoryRegion(memory, base, qmdAddress, 256)
	if descriptor == nil {
		return errors.New("QMD is outside fixture memory")
	}
	instructionAddress, err := DecodeFixtureQMD(descriptor, programRegion)
	if err != nil {
		return err
	}
	bundleAddress := instructionAddress - 8
	bundle := memoryRegion(memory, base, bundleAddress, 32)
	if bundle == nil {
		return errors.New("instruction bundle is outside fixture memory")
	}
	data := memoryRegion(memory, base, dataAddress, 12)
	if data == nil || dataAddress%4 != 0 {
		return errors.New("fixture data is outside memory or misaligned")
	}
	dataEnd := dataAddress + 12
	if (dataAddress < qmdAddress+256 && qmdAddress < dataEnd) ||
		(dataAddress < bundleAddress+32 && bundleAddress < dataEnd) {
		return errors.New("fixture data overlaps the descriptor or instruction bundle")
	}

	instruction := bundle[8:16]
	var registers Registers
	registers[2] = binary.LittleEndian.Uint32(data)
	registers[3] = binary.LittleEndian.Uint32(data[4:])
	if err := ExecuteIADD(instruction, &registers); err != nil {
		return err
	}
	binary.LittleEndian.PutUint32(data[8:], registers[instruction[0]])
	return nil
}

func memoryRegion(memory []byte, base, address, size uint64) []byte {
	if address < base {
		return nil
	}
	offset := address - base
	length := uint64(len(memory))
	if offset > length || size > length-offset {
		return nil
	}
	return memory[offset : offset+size]
}
