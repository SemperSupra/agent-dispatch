package vdev

import (
    "errors"
    "reflect"
    "sync"
    "testing"
)
const RadarBBP uint64 = 0xA000420C // target-evidence fixture, not real silicon

func permitted() Capabilities {
    return Capabilities{ReadRanges:[]Range{{RadarBBP,RadarBBP}},
        WriteRanges:[]Range{{RadarBBP,RadarBBP}},IRQs:map[uint32]bool{17:true},VirtualTime:true}
}
func TestFailClosedAndBoundedRegister(t *testing.T) {
    d:=New(permitted(),map[uint64]uint32{RadarBBP:0x1b})
    if _,err:=d.Read(RadarBBP+4);!errors.Is(err,ErrDenied){t.Fatal("unknown MMIO read admitted")}
    if err:=d.Write(RadarBBP+4,0xffffffff);!errors.Is(err,ErrDenied){t.Fatal("out-of-range write admitted")}
    if err:=d.Write(RadarBBP+1,0);!errors.Is(err,ErrDenied){t.Fatal("unaligned register write admitted")}
    v,err:=d.Read(RadarBBP);if err!=nil||v!=0x1b{t.Fatalf("initial read %x %v",v,err)}
    if err:=d.Write(RadarBBP,v|0x80);err!=nil{t.Fatal(err)}
    v,_=d.Read(RadarBBP);if v!=0x9b{t.Fatalf("unexpected radar BBP value %x",v)}
    if err:=d.Interrupt(18);!errors.Is(err,ErrDenied){t.Fatal("unlisted IRQ admitted")}
    if err:=d.Interrupt(17);err!=nil{t.Fatal(err)}
    if err:=d.Advance(5);err!=nil{t.Fatal(err)}
    snap:=d.Snapshot()
    if err:=d.Write(RadarBBP,0);err!=nil{t.Fatal(err)}
    d.Restore(snap)
    v,_=d.Read(RadarBBP);if v!=0x9b{t.Fatal("snapshot restore failed")}
    events:=d.Events()
    if len(events)<10 || !events[0].Denied || !events[1].Denied{t.Fatalf("audit gap: %#v",events)}
    for i,e:=range events{if e.Sequence!=uint64(i+1){t.Fatal("noncontiguous evidence sequence")}}
}
func TestNoImplicitEffects(t *testing.T) {
    d:=New(Capabilities{},nil)
    if err:=d.Write(RadarBBP,0x80);!errors.Is(err,ErrDenied){t.Fatal("physical-like MMIO admitted")}
    if err:=d.Interrupt(17);!errors.Is(err,ErrDenied){t.Fatal("IRQ admitted")}
    if err:=d.Advance(1);!errors.Is(err,ErrDenied){t.Fatal("time actuator admitted")}
    if _,err:=d.Read(RadarBBP);!errors.Is(err,ErrDenied){t.Fatal("read admitted")}
}
func TestImmutableAdmission(t *testing.T) {
    c:=permitted();d:=New(c,nil)
    c.WriteRanges[0].End=^uint64(0)
    c.IRQs[9]=true
    if err:=d.Write(RadarBBP+4,1);!errors.Is(err,ErrDenied){t.Fatal("caller expanded range")}
    if err:=d.Interrupt(9);!errors.Is(err,ErrDenied){t.Fatal("caller expanded IRQ")}
}
func TestReplayDeterministic(t *testing.T) {
    replay:=func()[]Event{
        d:=New(permitted(),map[uint64]uint32{RadarBBP:0x1b})
        _,_ = d.Read(RadarBBP)
        _=d.Write(RadarBBP,0x9b)
        _=d.Interrupt(17)
        _=d.Advance(10)
        return d.Events()
    }
    if !reflect.DeepEqual(replay(),replay()){t.Fatal("non-deterministic operation log")}
}
func TestConcurrentEventSerialization(t *testing.T) {
    d:=New(permitted(),nil)
    var wg sync.WaitGroup
    for i:=0;i<32;i++{wg.Add(1);go func(){defer wg.Done();_,_ = d.Read(RadarBBP)}()}
    wg.Wait()
    for i,e:=range d.Events(){if e.Sequence!=uint64(i+1){t.Fatal("concurrent event order corrupted")}}
}
