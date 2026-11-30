package main

import (
 "encoding/json"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestPositiveThreeVantages(t *testing.T) {
 r,err:=Scenario()
 if err!=nil{t.Fatal(err)}
 if r.Verdict!="PASS_SYNTHETIC_CESA_THREE_LAYER_OBSERVATORY_ONLY"||len(r.Events)!=8{
  t.Fatalf("unaccepted positive %+v",r)
 }
 if err:=Verify(r.Events,0xBEEFCAFE);err!=nil{t.Fatal(err)}
}
func TestSourceIdentityAndCustody(t *testing.T) {
 good:=map[string]interface{}{
  "artifact_identity":map[string]interface{}{"kind":"content-manifest","digest":FoundryDigest},
  "upstream":map[string]interface{}{"repository":"torvalds/linux","exact_revision":LinuxRevision},
  "files":[]interface{}{
   map[string]string{"path":"a","sha256":strings.Repeat("0",64)},
   map[string]string{"path":"b","sha256":strings.Repeat("1",64)},
   map[string]string{"path":"c","sha256":strings.Repeat("2",64)},
   map[string]string{"path":"d","sha256":strings.Repeat("3",64)},
   map[string]string{"path":"e","sha256":strings.Repeat("4",64)},
   map[string]string{"path":"f","sha256":strings.Repeat("5",64)},
  },
  "redistribution":map[string]interface{}{"public_publish_allowed":false},
 }
 dump:=func(v map[string]interface{})string{
  t.Helper()
  b,_:=json.Marshal(v);p:=filepath.Join(t.TempDir(),"foundry.json")
  if err:=os.WriteFile(p,b,0600);err!=nil{t.Fatal(err)}
  return p
 }
 if err:=BindFoundry(dump(good));err!=nil{t.Fatal(err)}
 bad:=map[string]interface{}{}
 for k,v:=range good {bad[k]=v}
 bad["artifact_identity"]=map[string]interface{}{"kind":"content-manifest","digest":"sha256:"+strings.Repeat("f",64)}
 if err:=BindFoundry(dump(bad));err==nil{t.Fatal("wrong Foundry digest admitted")}
 bad["artifact_identity"]=good["artifact_identity"]
 bad["redistribution"]=map[string]interface{}{"public_publish_allowed":true}
 if err:=BindFoundry(dump(bad));err==nil{t.Fatal("public publication erroneously admitted")}
}
func TestCausalForgeryRefusals(t *testing.T) {
 r,err:=Scenario();if err!=nil{t.Fatal(err)}
 clone:=func()[]Event{return append([]Event(nil),r.Events...)}
 for name,mut:=range map[string]func([]Event){
  "forged_guest_value":func(e []Event){e[6].Value=0},
  "missing_internal_event":func(e []Event){e[4].Operation="host_fake_dma"},
  "forged_completion":func(e []Event){e[5].Layer="host-command"},
  "wrong_source_identity":func(e []Event){e[0].Artifact="sha256:"+strings.Repeat("f",64)},
  "reordered_receipts":func(e []Event){e[7].Sequence=5},
  "invented_host_effect":func(e []Event){e[2].Operation="guest_memory_write"},
  "wrong_target_addr":func(e []Event){e[4].Dst=0x108},
  "wrong_result":func(e []Event){e[6].Outcome="SIMULATED"},
 } {
  t.Run(name,func(t *testing.T){
   events:=clone();mut(events)
   if err:=Verify(events,0xBEEFCAFE);err==nil{t.Fatal("admitted forged event")}
  })
 }
}
func TestFailClosedNoMMIOOrGuestMemorySideEffects(t *testing.T){
 d:=New()
 if err:=d.WriteRegister(0x900,0x100);err!=Denied{t.Fatal("unknown register write accepted")}
 if _,err:=d.ReadRegister(0x900);err!=Denied{t.Fatal("unknown register read accepted")}
 if err:=d.WriteRegister(RegSrc,0x80);err!=nil{t.Fatal(err)}
 if err:=d.WriteRegister(RegDst,0x3ff);err!=nil{t.Fatal(err)}
 if err:=d.WriteRegister(RegCount,4);err!=nil{t.Fatal(err)}
 if err:=d.WriteRegister(RegControl,Enable);err!=Denied{t.Fatal("invalid DMA destination allowed")}
 if val,_:=d.ReadGuestMemory(0x100);val!=0{t.Fatalf("denied DMA changed memory %x",val)}
 if val,_:=d.ReadRegister(RegInterrupt);val!=0{t.Fatal("denied DMA raised completion")}
 if err:=d.WriteRegister(RegControl,Enable|0x40000000);err!=Denied{t.Fatal("unknown DMA control flag accepted")}
 if err:=d.WriteRegister(RegInterrupt,DMAComplete);err!=Denied{t.Fatal("forged accelerator completion accepted")}
}
func TestDisabledDMAAndNoDirectGuestWrite(t *testing.T){
 d:=New()
 for _,p:=range [][2]uint32{{RegSrc,0x80},{RegDst,0x100},{RegCount,4},{RegControl,0}} {
  if err:=d.WriteRegister(p[0],p[1]);err!=nil{t.Fatal(err)}
 }
 if val,_:=d.ReadGuestMemory(0x100);val!=0{t.Fatal("disabled accelerator modified memory")}
 if val,_:=d.ReadRegister(RegInterrupt);val!=0{t.Fatal("disabled accelerator completed")}
 if _,err:=d.ReadGuestMemory(0x200);err!=Denied{t.Fatal("unauthorized guest address admitted")}
}
