package isa

import (
    "encoding/binary"
    "testing"
)

func compareWord(cmp,dest,gate uint64,signed bool) uint64 {
    w:=uint64(0x5b60038000300207)|cmp<<49|dest<<3|gate<<16
    if signed { w|=1<<48 }
    return w
}
func cmpBytes(word uint64) []byte {
    raw:=make([]byte,8)
    binary.LittleEndian.PutUint64(raw,word)
    return raw
}

func TestComparePredicateMatrix(t *testing.T) {
    values:=[]uint32{0,1,7,0x7fffffff,0x80000000,0xffffffff}
    cases,writes,skips,chains:=0,0,0,0
    for _, signed:=range []bool{false,true} {
        for cmp:=uint64(1);cmp<=6;cmp++ {
            for _,a:=range values {
                for _,b:=range values {
                    // Independent signed-order oracle maps to unsigned ordering.
                    x,y:=a,b
                    if signed { x^=1<<31; y^=1<<31 }
                    expect:=[6]bool{x<y,x==y,x<=y,x>y,x!=y,x>=y}[cmp-1]
                    for _,dest:=range []uint64{0,2,6} {
                        for gate:=uint64(0);gate<16;gate++ {
                            for _,all:=range []bool{false,true} {
                                p:=PredicateFile{all,all,all,all,all,all,all}
                                truth:=[16]bool{all,all,all,all,all,all,all,true,!all,!all,!all,!all,!all,!all,!all,false}
                                want:=p
                                if truth[gate] { want[dest]=expect }
                                before:=Registers{1:99,2:a,3:b}
                                r:=before
                                wrote,err:=ExecuteComparePredicate(cmpBytes(compareWord(cmp,dest,gate,signed)),&r,&p)
                                if err!=nil || wrote!=truth[gate] || p!=want || r!=before {
                                    t.Fatalf("compare=%d signed=%v a=%x b=%x dest=%d gate=%d err=%v",cmp,signed,a,b,dest,gate,err)
                                }
                                cases++
                                if wrote { writes++ } else { skips++ }
                                // Chain actual compare output into already qualified IADD.
                                for _,inv:=range []uint64{0,8} {
                                    state:=r
                                    wantR:=r
                                    take:=want[dest]!=(inv!=0)
                                    if take { wantR[1]=uint32((uint64(a)+uint64(b))%(1<<32)) }
                                    got,err:=ExecutePredicatedIADD(cmpBytes(0x5c10000000300201|(dest+inv)<<16),&state,p)
                                    if err!=nil || got!=take || state!=wantR { t.Fatal("compare to IADD mismatch",cmp,dest,gate,inv,err) }
                                    chains++
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if cases!=41472 || writes!=20736 || skips!=20736 || chains!=82944 { t.Fatal(cases,writes,skips,chains) }
    t.Logf("COMPARE_MATRIX cases=%d writes=%d skips=%d chained_iadd=%d",cases,writes,skips,chains)
}

func TestComparePredicateRefusal(t *testing.T) {
    const fields uint64=7<<3|0xff<<8|0xf<<16|0xff<<20|0xf<<48
    // Invalid opcode/modifier bits must refuse even with false P0.
    base:=compareWord(2,0,0,false)
    cases:=0
    for bit:=0;bit<64;bit++ {
        if fields&(uint64(1)<<bit)!=0 { continue }
        p:=PredicateFile{}
        r:=Registers{1:99,2:2,3:3}
        original:=r
        wrote,err:=ExecuteComparePredicate(cmpBytes(base^(uint64(1)<<bit)),&r,&p)
        if err==nil || wrote || r!=original || p!=(PredicateFile{}) { t.Fatal("bad bit",bit) }
        cases++
    }
    for _,word:=range []uint64{compareWord(0,0,0,false),compareWord(7,0,0,false),compareWord(2,7,0,false),
        base&^(0xff<<8)|0xff<<8,base&^(0xff<<20)|0xff<<20} {
        p:=PredicateFile{}
        r:=Registers{}
        wrote,err:=ExecuteComparePredicate(cmpBytes(word),&r,&p)
        if err==nil || wrote || r!=(Registers{}) || p!=(PredicateFile{}) { t.Fatal("unsupported fields") }
        cases++
    }
    for _,size:=range []int{0,7,9} {
        p:=PredicateFile{}
        r:=Registers{}
        wrote,err:=ExecuteComparePredicate(make([]byte,size),&r,&p)
        if err==nil || wrote || r!=(Registers{}) || p!=(PredicateFile{}) { t.Fatal("malformed length") }
        cases++
    }
    p:=PredicateFile{}
    r:=Registers{}
    if wrote,err:=ExecuteComparePredicate(cmpBytes(base),nil,&p);err==nil||wrote { t.Fatal("nil registers") }
    if wrote,err:=ExecuteComparePredicate(cmpBytes(base),&r,nil);err==nil||wrote { t.Fatal("nil predicates") }
    cases+=2
    if cases!=47 { t.Fatalf("count=%d",cases) }
    t.Logf("COMPARE_REFUSALS cases=%d",cases)
}
