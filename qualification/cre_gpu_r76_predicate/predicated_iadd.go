// Predicate-controlled plain register IADD; composable with the pinned R01 ISA.
// This is one CPU-interpreted lane, not a Maxwell warp, GPU, or guest driver.
package isa

import (
    "encoding/binary"
    "errors"
)

// PredicateFile contains caller-supplied P0-P6. PT is a constant true, not state.
type PredicateFile [7]bool

// ExecutePredicatedIADD returns whether the instruction wrote a register.
// It validates the complete plain-register form even if the predicate is false.
// Unsupported modifiers, RZ and malformed input are refused without effects.
func ExecutePredicatedIADD(instruction []byte, registers *Registers, predicates PredicateFile) (bool, error) {
    if len(instruction) != 8 || registers == nil {
        return false, errors.New("expected one little-endian word and register file")
    }
    word := binary.LittleEndian.Uint64(instruction)
    // Maxwell GM107 donor tabpred: bits 16..18 select P0-P6 or PT;
    // bit 19 negates. The inverted PT encoding is "never".
    pred := (word >> 16) & 7
    take := pred == 7
    if pred < 7 {
        take = predicates[pred]
    }
    if word & (1 << 19) != 0 {
        take = !take
    }
    var normalized [8]byte
    binary.LittleEndian.PutUint64(normalized[:], (word &^ (0xf << 16)) | (7 << 16))
    trial := *registers
    if err := ExecuteIADD(normalized[:], &trial); err != nil {
        return false, err
    }
    if take {
        *registers = trial
    }
    return take, nil
}
