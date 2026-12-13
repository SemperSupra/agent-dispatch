// Package isa models a single, already framed Maxwell instruction word.
package isa

import (
	"encoding/binary"
	"errors"
)

// Registers contains the writable registers for one lane. Register 255 (RZ)
// is outside this fixture's admitted operand set.
type Registers [255]uint32

// ExecuteIADD executes the unpredicated register form of IADD without modifiers.
// On refusal, it leaves the register file unchanged.
func ExecuteIADD(instruction []byte, registers *Registers) error {
	if len(instruction) != 8 || registers == nil {
		return errors.New("expected one little-endian instruction and a register file")
	}

	// GM107 form and operand offsets are documented in the Maxwell source audit.
	// All bits outside the three register fields must match the plain PT form.
	const operandBits uint64 = 0xff | 0xff<<8 | 0xff<<20
	const plainIADD uint64 = 0x5c10000000070000
	word := binary.LittleEndian.Uint64(instruction)
	if word&^operandBits != plainIADD {
		return errors.New("unsupported Maxwell instruction form")
	}

	destination := byte(word)
	left := byte(word >> 8)
	right := byte(word >> 20)
	if destination == 255 || left == 255 || right == 255 {
		return errors.New("RZ is outside the admitted operand set")
	}
	registers[destination] = registers[left] + registers[right]
	return nil
}
