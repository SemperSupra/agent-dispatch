// Conditional store extension of the existing compiler-witness CPU slice.
// The memory permissions are explicitly simulated, not a GMMU implementation.
package isa

import (
    "encoding/binary"
    "errors"
)

type StoreOutcome string
const (
    StoreWritten StoreOutcome = "WRITTEN"
    StoreSkipped StoreOutcome = "SKIPPED"
    StoreRefused StoreOutcome = "REFUSED"
)

// RunConditionalStoreSlice accepts the original two LDG and IADD words and
// the exact STG word with only its instruction-predicate field variable.
// Loads and addition are unconditional. A false STG predicate skips the
// destination write permission check. The entire input memory is unchanged
// on refusal or skip. The bounded temporary is a CPU reference, not DMA.
func RunConditionalStoreSlice(code,memory []byte,memoryBase,dataAddress uint64,
    predicates PredicateFile,readAllowed,writeAllowed bool) (StoreOutcome,error) {
    const limit=uint64(1)<<40
    if len(code)<0x38 || memoryBase>=limit || uint64(len(memory))>limit-memoryBase ||
       dataAddress%4!=0 || dataAddress<memoryBase || dataAddress>limit-12 {
        return StoreRefused,errors.New("invalid code or memory bounds")
    }
    data:=memoryRegion(memory,memoryBase,dataAddress,12)
    if data==nil {
        return StoreRefused,errors.New("data outside fixture")
    }
    word:=binary.LittleEndian.Uint64(code[0x30:0x38])
    const plainStore uint64=0xeedc200000870002
    if word &^ (0xf<<16) != plainStore &^ (0xf<<16) {
        return StoreRefused,errors.New("unsupported store form")
    }
    selector:=(word>>16)&7
    take:=selector==7
    if selector<7 { take=predicates[selector] }
    if word&(1<<19)!=0 { take=!take }
    if !readAllowed {
        return StoreRefused,errors.New("simulated load permission denied")
    }
    // Existing interpreter checks all four native witness words and computes
    // the candidate result. No input write is performed before the final gate.
    var normalized [0x38]byte
    copy(normalized[:],code)
    binary.LittleEndian.PutUint64(normalized[0x30:],plainStore)
    var scratch [12]byte
    copy(scratch[:],data)
    if err:=RunWitnessMemorySlice(normalized[:],scratch[:],dataAddress,dataAddress);err!=nil {
        return StoreRefused,err
    }
    if !take { return StoreSkipped,nil }
    if !writeAllowed {
        return StoreRefused,errors.New("simulated store permission denied")
    }
    copy(data[8:12],scratch[8:12])
    return StoreWritten,nil
}
