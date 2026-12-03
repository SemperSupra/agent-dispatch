package isa

import (
    "bytes"
    "encoding/binary"
    "testing"
)

func storeCode(predicate uint64) []byte {
    code:=make([]byte,0x38)
    binary.LittleEndian.PutUint64(code[0x10:],0xeed4200000070002)
    binary.LittleEndian.PutUint64(code[0x18:],0xeed4200000470003)
    binary.LittleEndian.PutUint64(code[0x28:],0x5c10000000370202)
    binary.LittleEndian.PutUint64(code[0x30:],0xeedc200000800002|predicate<<16)
    return code
}

func TestConditionalStoreMatrix(t *testing.T) {
    const base=uint64(1<<40)-20
    pairs:=[][2]uint32{{0,0},{1,2},{0xffffffff,2},{0x80000000,0x80000000},{0xffffffff,0xffffffff}}
    cases,writes,skips,refusals:=0,0,0,0
    for gate:=uint64(0);gate<16;gate++ {
        for mask:=0;mask<128;mask++ {
            var p PredicateFile
            for i:=range p { p[i]=mask&(1<<i)!=0 }
            truth:=[16]bool{p[0],p[1],p[2],p[3],p[4],p[5],p[6],true,!p[0],!p[1],!p[2],!p[3],!p[4],!p[5],!p[6],false}
            for _,pair:=range pairs {
                for _,read:=range []bool{false,true} {
                    for _,write:=range []bool{false,true} {
                        memory:=bytes.Repeat([]byte{0xa5},20)
                        binary.LittleEndian.PutUint32(memory[4:],pair[0])
                        binary.LittleEndian.PutUint32(memory[8:],pair[1])
                        expected:=bytes.Clone(memory)
                        want:=StoreRefused
                        if read {
                            if !truth[gate] { want=StoreSkipped } else if write {
                                want=StoreWritten
                                binary.LittleEndian.PutUint32(expected[12:],uint32((uint64(pair[0])+uint64(pair[1]))%(1<<32)))
                            }
                        }
                        code:=storeCode(gate)
                        originalCode:=bytes.Clone(code)
                        got,err:=RunConditionalStoreSlice(code,memory,base,base+4,p,read,write)
                        if got!=want || (err!=nil)!=(want==StoreRefused) || !bytes.Equal(memory,expected) || !bytes.Equal(code,originalCode) {
                            t.Fatalf("gate=%d mask=%d pair=%v read=%v write=%v outcome=%s err=%v memory=%x",gate,mask,pair,read,write,got,err,memory)
                        }
                        cases++
                        switch got {case StoreWritten:writes++;case StoreSkipped:skips++;case StoreRefused:refusals++}
                    }
                }
            }
        }
    }
    if cases!=40960 || writes!=5120 || skips!=10240 || refusals!=25600 { t.Fatal(cases,writes,skips,refusals) }
    t.Logf("STORE_MATRIX cases=%d writes=%d skips=%d refusals=%d",cases,writes,skips,refusals)
}

func TestConditionalStoreInvalidInput(t *testing.T) {
    const base=uint64(1<<40)-20
    original:=bytes.Repeat([]byte{0xa5},20)
    cases:=0
    // Mutate every non-predicate bit in all four admitted instruction words.
    // Even a never-executed store must not mask malformed instruction shape.
    for _,offset:=range []int{0x10,0x18,0x28,0x30} {
        for bit:=0;bit<64;bit++ {
            if offset==0x30 && bit>=16 && bit<20 { continue }
            code:=storeCode(15)
            code[offset+bit/8]^=1<<(bit%8)
            memory:=bytes.Clone(original)
            got,err:=RunConditionalStoreSlice(code,memory,base,base+4,PredicateFile{},true,true)
            if got!=StoreRefused || err==nil || !bytes.Equal(memory,original) { t.Fatal("bad instruction",offset,bit) }
            cases++
        }
    }
    for _,address:=range []uint64{base-4,base+1,base+12,1<<40} {
        memory:=bytes.Clone(original)
        got,err:=RunConditionalStoreSlice(storeCode(7),memory,base,address,PredicateFile{},true,true)
        if got!=StoreRefused || err==nil || !bytes.Equal(memory,original) { t.Fatal("bad address",address) }
        cases++
    }
    for _,length:=range []int{0,7,0x37} {
        memory:=bytes.Clone(original)
        got,err:=RunConditionalStoreSlice(storeCode(7)[:length],memory,base,base+4,PredicateFile{},true,true)
        if got!=StoreRefused || err==nil || !bytes.Equal(memory,original) { t.Fatal("bad code length",length) }
        cases++
    }
    if cases!=259 { t.Fatal(cases) }
    t.Logf("STORE_INVALID_INPUT cases=%d",cases)
}
