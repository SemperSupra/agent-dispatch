package isa

import (
	"encoding/binary"
	"errors"
)

// RunWitnessMemorySlice interprets the two loads, add and store from the
// source-built UAM witness. The caller supplies the 64-bit address that the
// shader's constant-buffer bootstrap would have loaded into R0:R1. Bundle
// scheduling, cache behavior and shader termination are outside this slice.
func RunWitnessMemorySlice(code, memory []byte, memoryBase, dataAddress uint64) error {
	const addressSpace = 1 << 40
	if memoryBase >= addressSpace || uint64(len(memory)) > addressSpace-memoryBase {
		return errors.New("fixture memory is outside the GPU address space")
	}
	if len(code) < 0x38 ||
		binary.LittleEndian.Uint64(code[0x10:]) != 0xeed4200000070002 || // LDG.E.B32 R2, [R0].
		binary.LittleEndian.Uint64(code[0x18:]) != 0xeed4200000470003 || // LDG.E.B32 R3, [R0+4].
		binary.LittleEndian.Uint64(code[0x28:]) != 0x5c10000000370202 || // IADD R2, R2, R3.
		binary.LittleEndian.Uint64(code[0x30:]) != 0xeedc200000870002 { // STG.E.B32 [R0+8], R2.
		return errors.New("expected the compiler witness load/add/store slice")
	}
	data := memoryRegion(memory, memoryBase, dataAddress, 12)
	if data == nil || dataAddress%4 != 0 {
		return errors.New("witness data is outside memory or misaligned")
	}

	var registers Registers
	registers[2] = binary.LittleEndian.Uint32(data)
	registers[3] = binary.LittleEndian.Uint32(data[4:])
	if err := ExecuteIADD(code[0x28:0x30], &registers); err != nil {
		return err
	}
	binary.LittleEndian.PutUint32(data[8:], registers[2])
	return nil
}
