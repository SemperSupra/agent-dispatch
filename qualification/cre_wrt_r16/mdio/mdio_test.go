package mdio

import (
    "errors"
    "sync"
    "testing"
)
func must(t *testing.T,d *Device,smi,reg uint8)uint16{
    t.Helper()
    val,err:=d.Read(smi,reg)
    if err!=nil {t.Fatalf("read %02x/%02x: %v",smi,reg,err)}
    return val
}
func TestExact6352DetectionAndPortTopology(t *testing.T){
    d,err:=New(3);if err!=nil{t.Fatal(err)}
    if got:=must(t,d,PortBase,PortID);got!=0x3523{t.Fatalf("product+chosen revision = %04x",got)}
    for port:=uint8(0);port<PortCount;port++{
        got:=must(t,d,PortBase+port,PortID)
        if got&0xfff0!=ProductID{t.Fatal("mismatched product detect ID")}
    }
    if _,err:=d.Read(PortBase+PortCount,PortID);!errors.Is(err,ErrDenied){t.Fatal("8th port was admitted")}
    if _,err:=d.Read(Global1,GlobalVTU);!errors.Is(err,ErrDenied){t.Fatal("unmodeled VTU read admitted")}
    if _,err:=d.Read(Global2,GlobalATU);!errors.Is(err,ErrDenied){t.Fatal("unmodeled ATU read admitted")}
}
func TestSyntheticPortBoundedVLANRegisters(t *testing.T){
    d,_:=New(0)
    if err:=d.Write(PortBase+2,PortBaseVLAN,0x55);err!=nil{t.Fatal(err)}
    if err:=d.Write(PortBase+2,PortPVID,4095);err!=nil{t.Fatal(err)}
    if got:=must(t,d,PortBase+2,PortBaseVLAN);got!=0x55{t.Fatal("port VLAN")}
    if got:=must(t,d,PortBase+2,PortPVID);got!=4095{t.Fatal("PVID")}
    if got:=must(t,d,PortBase+3,PortPVID);got!=0{t.Fatal("port state bleed")}
}
func TestUnknownOperationsDenyWithoutStateEffects(t *testing.T){
    d,_:=New(0)
    if err:=d.Write(PortBase,PortBaseVLAN,0x7f);err!=nil{t.Fatal(err)}
    for _,test:=range []struct{smi,reg uint8;val uint16}{
        {PortBase,PortID,0x0001},
        {PortBase,PortBaseVLAN,0x0080},
        {PortBase,PortPVID,0x1000},
        {Global1,GlobalVTU,0x8000},
        {Global1,GlobalATU,0x3000},
        {0x1d,PortID,0},
        {0x0,PortID,0},
    } {
        if err:=d.Write(test.smi,test.reg,test.val);!errors.Is(err,ErrDenied){
            t.Fatalf("unadmitted write %02x/%02x",test.smi,test.reg)
        }
    }
    if got:=must(t,d,PortBase,PortBaseVLAN);got!=0x7f{t.Fatal("denied write changed state")}
    if got:=must(t,d,PortBase,PortID)&0xfff0;got!=ProductID{t.Fatal("denied write changed ID")}
    for i,e:=range d.Events(){
        if e.Sequence!=uint64(i+1){t.Fatal("event sequence corrupted")}
    }
}
func TestUnsupportedAndRevisionDenials(t *testing.T){
    if _,err:=New(0x10);!errors.Is(err,ErrDenied){t.Fatal("unsupported synthetic revision")}
    d,_:=New(0)
    if _,err:=d.Read(PortBase,0x1f);!errors.Is(err,ErrDenied){t.Fatal("arbitrary register read allowed")}
    if err:=d.Write(Global2,0x16,0x1);!errors.Is(err,ErrDenied){t.Fatal("unmodeled AVB data admitted")}
}
func TestConcurrentSyntheticEvents(t *testing.T){
    d,_:=New(0)
    var wg sync.WaitGroup
    for i:=0;i<80;i++{wg.Add(1);go func(){defer wg.Done();_,_=d.Read(PortBase,PortID)}()}
    wg.Wait()
    events:=d.Events()
    if len(events)!=80{t.Fatalf("event count %d",len(events))}
    for i,e:=range events{if e.Sequence!=uint64(i+1){t.Fatal("sequence gap")}}
}
