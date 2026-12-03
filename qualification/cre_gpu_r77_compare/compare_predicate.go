// Narrow Maxwell ISETP candidate. The first predicate output is writable;
// the second destination and the third input are PT. Boolean operation AND.
// One host-interpreted lane; no GPU/driver/warp timing claim.
package isa

import (
    "encoding/binary"
    "errors"
)

// ExecuteComparePredicate accepts only the register form, six comparison
// functions, signed/unsigned operands, AND PT, and an explicit predicate gate.
// PT as second destination discards that output. RZ and other modifiers refuse.
func ExecuteComparePredicate(raw []byte, registers *Registers, predicates *PredicateFile) (bool, error) {
    if len(raw)!=8 || registers==nil || predicates==nil {
        return false,errors.New("invalid input")
    }
    word:=binary.LittleEndian.Uint64(raw)
    const fields uint64 = 7<<3 | 0xff<<8 | 0xf<<16 | 0xff<<20 | 0xf<<48
    const base uint64 = 0x5b60038000000007
    if word &^ fields != base {
        return false,errors.New("unsupported ISETP form")
    }
    dest,left,right:=byte(word>>3)&7,byte(word>>8),byte(word>>20)
    cmp:=(word>>49)&7
    if dest==7 || left==255 || right==255 || cmp<1 || cmp>6 {
        return false,errors.New("unsupported predicate/register/compare")
    }
    // Read the gate before writing the destination, including aliasing.
    selector:=(word>>16)&7
    take:=selector==7
    if selector<7 { take=predicates[selector] }
    if word&(1<<19)!=0 { take=!take }
    if !take { return false,nil }
    a,b:=registers[left],registers[right]
    var lt,eq bool
    if word&(1<<48)!=0 { lt=int32(a)<int32(b) } else { lt=a<b }
    eq=a==b
    var value bool
    switch cmp {
    case 1: value=lt
    case 2: value=eq
    case 3: value=lt||eq
    case 4: value=!lt&&!eq
    case 5: value=!eq
    case 6: value=!lt
    }
    predicates[dest]=value
    return true,nil
}
