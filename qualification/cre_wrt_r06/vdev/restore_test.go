package vdev
import ("testing"; "errors")
func TestRestoreCannotBypassAdmission(t *testing.T) {
 d:=New(Capabilities{ReadRanges:[]Range{{4,4}}},map[uint64]uint32{4:7})
 for _,s:=range []Snapshot{{Registers:map[uint64]uint32{4:8}},{Registers:map[uint64]uint32{}},{Tick:1,Registers:map[uint64]uint32{4:7}},{Registers:map[uint64]uint32{4:7,8:9}}} {
 if !errors.Is(d.Restore(s),ErrDenied){t.Fatal("restore bypass")}
 v,_:=d.Read(4);if v!=7 {t.Fatal("partial mutation")}
 }
}
