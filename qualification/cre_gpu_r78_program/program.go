// Fixed five-word Maxwell CPU-reference workload. Independent lane regions
// and externally supplied active mask are not hardware warp scheduling.
package isa

import (
    "encoding/binary"
    "errors"
)

const LaneCount = 32
const LaneBytes = 20

// Actual instruction words, with scheduling words outside this fixed slice.
var programOffsets = [5]int{0x10,0x18,0x28,0x30,0x38}
var programWords = [5]uint64{
    0xeed4200000070002, // LDG.E.32 R2,[R0]
    0xeed4200000470003, // LDG.E.32 R3,[R0+4]
    0x5b62038000370207, // ISETP.LT.U32.AND P0,PT,R2,R3,PT
    0x5c10000000300202, // @P0 IADD R2,R2,R3
    0xeedc200000800002, // @P0 STG.E.32 [R0+8],R2
}

type LaneEffects struct {
    Active uint32 `json:"active"`
    Compared uint32 `json:"compared"`
    PredicateTrue uint32 `json:"predicate_true"`
    Added uint32 `json:"added"`
    Stored uint32 `json:"stored"`
    Skipped uint32 `json:"skipped"`
    ReadDenied uint32 `json:"read_denied"`
    WriteDenied uint32 `json:"write_denied"`
}

func RunMaskedCompareStore(code,memory []byte,active,readAllowed,writeAllowed uint32) (LaneEffects,error) {
    if len(code)!=0x40 || len(memory)!=LaneCount*LaneBytes {
        return LaneEffects{},errors.New("invalid fixed workload shape")
    }
    for i,off:=range programOffsets {
        if binary.LittleEndian.Uint64(code[off:off+8])!=programWords[i] {
            return LaneEffects{},errors.New("unsupported instruction word")
        }
    }
    // Stage effects; an unexpected interpreter failure cannot partially commit.
    var staged [LaneCount*LaneBytes]byte
    copy(staged[:],memory)
    effects:=LaneEffects{Active:active}
    for lane:=0;lane<LaneCount;lane++ {
        bit:=uint32(1)<<lane
        if active&bit==0 { continue }
        if readAllowed&bit==0 { effects.ReadDenied|=bit; continue }
        data:=staged[lane*LaneBytes+4:lane*LaneBytes+16]
        var registers Registers
        var predicates PredicateFile
        registers[2]=binary.LittleEndian.Uint32(data[0:4])
        registers[3]=binary.LittleEndian.Uint32(data[4:8])
        didCompare,err:=ExecuteComparePredicate(code[0x28:0x30],&registers,&predicates)
        if err!=nil || !didCompare { return LaneEffects{},errors.New("compare invariant") }
        effects.Compared|=bit
        if predicates[0] { effects.PredicateTrue|=bit }
        didAdd,err:=ExecutePredicatedIADD(code[0x30:0x38],&registers,predicates)
        if err!=nil || didAdd!=predicates[0] { return LaneEffects{},errors.New("IADD invariant") }
        if !didAdd { effects.Skipped|=bit; continue }
        effects.Added|=bit
        if writeAllowed&bit==0 { effects.WriteDenied|=bit; continue }
        // The decoded STG writes the actual conditional IADD destination,
        // not an independently recomputed sum. Only this four-byte field changes.
        binary.LittleEndian.PutUint32(data[8:12],registers[2])
        effects.Stored|=bit
    }
    copy(memory,staged[:])
    return effects,nil
}
