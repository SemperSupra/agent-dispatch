package isa

import (
    "encoding/binary"
    "testing"
)

func wordBytes(word uint64) []byte {
    raw := make([]byte, 8)
    binary.LittleEndian.PutUint64(raw, word)
    return raw
}

func TestPredicatedIADDMatrix(t *testing.T) {
    // All 16 predicate encodings, all 128 P0-P6 assignments, five operand
    // pairs and three destination alias shapes. Independent uint64 oracle.
    pairs := [][2]uint32{{0,0},{1,2},{0xffffffff,2},{0x80000000,0x80000000},{0xffffffff,0xffffffff}}
    count, writes, skips := 0,0,0
    for encoded := 0; encoded < 16; encoded++ {
        for mask := 0; mask < 128; mask++ {
            var p PredicateFile
            for i := range p { p[i] = mask & (1<<i) != 0 }
            // Truth table is expressed separately from the implementation.
            truth := [16]bool{p[0],p[1],p[2],p[3],p[4],p[5],p[6],true,
                              !p[0],!p[1],!p[2],!p[3],!p[4],!p[5],!p[6],false}
            for _, pair := range pairs {
                for _, dest := range []uint64{1,2,3} {
                    var r Registers
                    for i := range r { r[i] = uint32(i)*0x10203 }
                    r[2], r[3] = pair[0], pair[1]
                    want := r
                    if truth[encoded] { want[dest] = uint32((uint64(pair[0])+uint64(pair[1])) % (1<<32)) }
                    raw := wordBytes(0x5c10000000300200 | uint64(encoded)<<16 | dest)
                    wrote,err := ExecutePredicatedIADD(raw,&r,p)
                    if err != nil || wrote != truth[encoded] || r != want {
                        t.Fatalf("predicate %d mask %d operands %v destination %d: effect mismatch, wrote=%v err=%v",encoded,mask,pair,dest,wrote,err)
                    }
                    count++
                    if wrote { writes++ } else { skips++ }
                }
            }
        }
    }
    if count!=30720 || writes!=15360 || skips!=15360 { t.Fatal(count,writes,skips) }
    t.Logf("PREDICATE_MATRIX cases=%d writes=%d skips=%d",count,writes,skips)
}

func TestPredicatedIADDRefusal(t *testing.T) {
    // Flip each bit outside the admitted operand/predicate fields.
    // Refusal must not be hidden by a false predicate.
    const fields = uint64(0xff | 0xff<<8 | 0xf<<16 | 0xff<<20)
    const base = uint64(0x5c10000000300201)
    count := 0
    for _, pred := range []PredicateFile{{},{true,true,true,true,true,true,true}} {
        for bit:=0;bit<64;bit++ {
            if fields & (uint64(1)<<bit)!=0 { continue }
            before:=Registers{1:99,2:0xffffffff,3:2}
            r:=before
            wrote,err:=ExecutePredicatedIADD(wordBytes(base ^ (uint64(1)<<bit)),&r,pred)
            if err==nil || wrote || r!=before { t.Fatalf("unsupported bit %d",bit) }
            count++
        }
        // RZ remains outside this scoped fixture.
        for _, w:=range []uint64{(base&^0xff)|0xff,(base&^(0xff<<8))|(0xff<<8),(base&^(0xff<<20))|(0xff<<20)} {
            before:=Registers{1:99,2:7,3:2}
            r:=before
            wrote,err:=ExecutePredicatedIADD(wordBytes(w),&r,pred)
            if err==nil || wrote || r!=before { t.Fatal("RZ accepted") }
            count++
        }
    }
    for _, size:=range []int{0,7,9,16} {
        before:=Registers{1:99}
        r:=before
        wrote,err:=ExecutePredicatedIADD(make([]byte,size),&r,PredicateFile{})
        if err==nil || wrote || r!=before { t.Fatal("malformed length accepted") }
        count++
    }
    if wrote,err:=ExecutePredicatedIADD(wordBytes(base),nil,PredicateFile{}); err==nil || wrote { t.Fatal("nil state accepted") }
    count++
    if count!=83 { t.Fatalf("refusal matrix count=%d",count) }
    t.Logf("PREDICATE_REFUSALS cases=%d",count)
}
