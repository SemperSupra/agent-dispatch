package isa

import (
    "bytes"
    "encoding/binary"
    "encoding/json"
    "testing"
)

func originalProgram() []byte {
    // Independent literal encoding witness, not generated from implementation tables.
    raw:=make([]byte,0x40)
    for _,v:=range []struct{ off int; word uint64 }{
        {0x10,0xeed4200000070002},{0x18,0xeed4200000470003},
        {0x28,0x5b62038000370207},{0x30,0x5c10000000300202},{0x38,0xeedc200000800002},
    } { binary.LittleEndian.PutUint64(raw[v.off:],v.word) }
    return raw
}

func makeWorkload(seed int) []byte {
    mem:=bytes.Repeat([]byte{0xa5},640)
    values:=[6][2]uint32{{1,2},{9,2},{7,7},{0x80000000,0xffffffff},{0xffffffff,0},{0,1}}
    for lane:=0;lane<32;lane++ {
        pair:=values[(lane+seed)%len(values)]
        binary.LittleEndian.PutUint32(mem[lane*20+4:],pair[0])
        binary.LittleEndian.PutUint32(mem[lane*20+8:],pair[1])
    }
    return mem
}

func oracle(mem []byte,active,read,write uint32) ([]byte,LaneEffects) {
    expect:=bytes.Clone(mem)
    effects:=LaneEffects{Active:active}
    for lane:=0;lane<32;lane++ {
        bit:=uint32(1)<<lane
        if active&bit==0 { continue }
        if read&bit==0 { effects.ReadDenied|=bit;continue }
        effects.Compared|=bit
        a:=binary.LittleEndian.Uint32(mem[lane*20+4:])
        b:=binary.LittleEndian.Uint32(mem[lane*20+8:])
        if a>=b { effects.Skipped|=bit;continue }
        effects.PredicateTrue|=bit
        effects.Added|=bit
        if write&bit==0 { effects.WriteDenied|=bit;continue }
        effects.Stored|=bit
        binary.LittleEndian.PutUint32(expect[lane*20+12:],uint32((uint64(a)+uint64(b))%(1<<32)))
    }
    return expect,effects
}

func TestMaskedProgramDOE(t *testing.T) {
    masks:=[]uint32{0,0xffffffff,0xaaaaaaaa,0x55555555,0x80000001}
    for i:=0;i<32;i++ { masks=append(masks,uint32(1)<<i) }
    permissions:=[]uint32{0,0xffffffff,0xaaaaaaaa,0x55555555}
    count:=0
    for _,active:=range masks {
        for _,read:=range permissions {
            for _,write:=range permissions {
                for seed:=0;seed<6;seed++ {
                    memory:=makeWorkload(seed)
                    code:=originalProgram()
                    original:=bytes.Clone(code)
                    expect,want:=oracle(memory,active,read,write)
                    got,err:=RunMaskedCompareStore(code,memory,active,read,write)
                    if err!=nil || got!=want || !bytes.Equal(memory,expect) || !bytes.Equal(code,original) {
                        t.Fatalf("mask=%08x read=%08x write=%08x seed=%d effects=%+v expected=%+v err=%v",active,read,write,seed,got,want,err)
                    }
                    if got.Stored|got.Skipped|got.ReadDenied|got.WriteDenied!=active {
                        t.Fatal("unclassified active lane")
                    }
                    count++
                }
            }
        }
    }
    if count!=3552 { t.Fatal(count) }
    t.Logf("MASKED_PROGRAM cases=%d lane_slots=%d",count,count*32)
}

func TestMalformedProgram(t *testing.T) {
    count:=0
    for _,off:=range []int{0x10,0x18,0x28,0x30,0x38} {
        for bit:=0;bit<64;bit++ {
            code:=originalProgram()
            code[off+bit/8]^=1<<(bit%8)
            mem:=makeWorkload(0)
            before:=bytes.Clone(mem)
            effects,err:=RunMaskedCompareStore(code,mem,0xffffffff,0xffffffff,0xffffffff)
            if err==nil||effects!=(LaneEffects{})||!bytes.Equal(mem,before) { t.Fatal("malformed code",off,bit) }
            count++
        }
    }
    for _,size:=range []int{0,63,65} {
        mem:=makeWorkload(0);before:=bytes.Clone(mem)
        effects,err:=RunMaskedCompareStore(make([]byte,size),mem,0,0,0)
        if err==nil||effects!=(LaneEffects{})||!bytes.Equal(mem,before) { t.Fatal("code length") }
        count++
    }
    for _,size:=range []int{0,639,641} {
        mem:=bytes.Repeat([]byte{0xa5},size);before:=bytes.Clone(mem)
        effects,err:=RunMaskedCompareStore(originalProgram(),mem,0,0,0)
        if err==nil||effects!=(LaneEffects{})||!bytes.Equal(mem,before) { t.Fatal("memory length") }
        count++
    }
    t.Logf("MASKED_REFUSALS cases=%d",count)
}

func TestOriginalWorkload(t *testing.T) {
    mem:=makeWorkload(0);before:=bytes.Clone(mem)
    const active=uint32(0xffffffff)
    const read=uint32(0xfffffffe)
    const write=uint32(0xefffffff)
    expect,want:=oracle(mem,active,read,write)
    got,err:=RunMaskedCompareStore(originalProgram(),mem,active,read,write)
    if err!=nil||got!=want||!bytes.Equal(mem,expect) { t.Fatal("original workload") }
    type row struct { Lane int `json:"lane"`; Left,Right,Before,After uint32; Outcome string }
    rows:=[]row{}
    for lane:=0;lane<32;lane++ {
        bit:=uint32(1)<<lane
        status:="INACTIVE"
        switch { case got.Stored&bit!=0: status="WRITTEN";case got.Skipped&bit!=0:status="SKIPPED";case got.ReadDenied&bit!=0:status="READ_DENIED";case got.WriteDenied&bit!=0:status="WRITE_DENIED" }
        rows=append(rows,row{lane,binary.LittleEndian.Uint32(before[lane*20+4:]),binary.LittleEndian.Uint32(before[lane*20+8:]),binary.LittleEndian.Uint32(before[lane*20+12:]),binary.LittleEndian.Uint32(mem[lane*20+12:]),status})
    }
    data,err:=json.Marshal(struct{ Scope string `json:"scope"`;Effects LaneEffects `json:"effects"`;Rows []row `json:"rows"` }{"HOST_CPU_REFERENCE_NOT_WARP_SCHEDULER",got,rows})
    if err!=nil { t.Fatal(err) }
    t.Logf("ORIGINAL_WORKLOAD %s",data)
}
