package main

import (
 "encoding/json"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func goodDMA() []event {
 return []event{
  {"readl 0x57000000","OK 0x12b000a1"},
  {"writel 0x80007000 0x00000000","OK"},
  {"readl 0x80007000","OK 0x0"},
  {"writel 0x5800008c 0x00000001","OK"},
  {"readl 0x80007000","OK 0x0"},
  {"writel 0x5800008c 0x00000000","OK"},
  {"writel 0x57002254 0x10000000","OK"},
  {"writel 0x5800008c 0x00000001","OK"},
  {"readl 0x80007000","OK 0xbeefcafe"},
  {"readl 0x58000088","OK 0x1"},
 }
}
func dmaSequence() []expected {
 return []expected{
  {"readl 0x57000000",num(0x12b000a1)},
  {"writel 0x80007000 0x00000000",nil},
  {"readl 0x80007000",num(0)},
  {"writel 0x5800008c 0x00000001",nil},
  {"readl 0x80007000",num(0)},
  {"writel 0x5800008c 0x00000000",nil},
  {"writel 0x57002254 0x10000000",nil},
  {"writel 0x5800008c 0x00000001",nil},
  {"readl 0x80007000",num(0xbeefcafe)},
  {"readl 0x58000088",num(1)},
 }
}
func TestPositiveOrderedEvidence(t *testing.T){
 if e:=checkTimeline(goodDMA(),dmaSequence(),nil);e!=nil{t.Fatal(e)}
}
func TestDeniedGateCannotWriteMemory(t *testing.T){
 e:=goodDMA()
 e[4].Response="OK 0xbeefcafe"
 if checkTimeline(e,dmaSequence(),nil)==nil{t.Fatal("denied BAR1 accepted")}
}
func TestCrossVantageOrdering(t *testing.T){
 e:=goodDMA();e[8],e[7]=e[7],e[8]
 if checkTimeline(e,dmaSequence(),nil)==nil{t.Fatal("effect before accelerator submission accepted")}
}
func TestMissingGuestReadback(t *testing.T){
 e:=append([]event{},goodDMA()...);e=e[:len(e)-2]
 if checkTimeline(e,dmaSequence(),nil)==nil{t.Fatal("missing memory effect accepted")}
}
func TestForgedDirectWrite(t *testing.T){
 e:=goodDMA();e=append(e,event{"writel 0x80007000 0xbeefcafe","OK"})
 if checkTimeline(e,dmaSequence(),map[string]bool{"writel 0x80007000 0xbeefcafe":true})==nil{t.Fatal("direct memory forgery accepted")}
}
func TestFailedQTestResponse(t *testing.T){
 e:=goodDMA();e[3].Response="FAIL"
 if checkTimeline(e,dmaSequence(),nil)==nil{t.Fatal("protocol failure accepted")}
}
func TestManifestScopeNeverClaimsHardware(t *testing.T){
 r:=report{Schema:"cre.accelerator-vantage-replay/v1",NativeCREConnected:false,
  IndependentPhysicalSensor:false,HardwareParity:false,
  ClockDomain:"ORDER_ONLY",EventLoss:"UNKNOWN",MutationAuthority:"NONE"}
 b,_:=json.Marshal(r)
 var rec map[string]interface{}
 if e:=json.Unmarshal(b,&rec);e!=nil{t.Fatal(e)}
 for _,key:=range []string{"nativeCREConnected","independentPhysicalSensor","hardwareParity"}{
  if rec[key]!=false{t.Fatalf("elevated claim %s",key)}
 }
}
func TestRejectUnknownArtifactPin(t *testing.T){
 d:=t.TempDir();p:=filepath.Join(d,"arbitrary.zip")
 if e:=os.WriteFile(p,[]byte("not a verified artifact"),0600);e!=nil{t.Fatal(e)}
 if _,e:=readZIP(p,gpu);e==nil||!strings.Contains(e.Error(),"ARTIFACT_IDENTITY_MISMATCH"){t.Fatalf("failed to reject fake artifact: %v",e)}
}
func TestRejectForgedVendorSource(t *testing.T){
 v:=verdict{Schema:gpu.schema,SourceCommit:"0000000000000000000000000000000000000000",BinarySHA:modelBinarySHA,Pass:true,
  Trial:trial{Pass:true,Checks:map[string]bool{"disabled_bar1_does_not_write":true,"enabled_bar1_target_payload":true,"fifo_get_advanced":true},TargetAfterNegative:"0x0",TargetAfterGPU:"0xbeefcafe",GPFIFOGet:1}}
 t0:=transcript{Events:goodDMA()}
 a,_:=json.Marshal(v);b,_:=json.Marshal(t0)
 if _,err:=validate(gpu,map[string][]byte{"verdict.json":a,gpu.transcript:b});err==nil{t.Fatal("forged donor accepted")}
}
func TestRejectVendorPhysicalClaim(t *testing.T){
 v:=verdict{Schema:gpu.schema,SourceCommit:modelSource,BinarySHA:modelBinarySHA,Pass:true,PhysicalFidelity:true}
 t0:=transcript{Events:goodDMA()}
 a,_:=json.Marshal(v);b,_:=json.Marshal(t0)
 if _,err:=validate(gpu,map[string][]byte{"verdict.json":a,gpu.transcript:b});err==nil{t.Fatal("physical parity forgery accepted")}
}
func TestRejectIncompleteProducerClaim(t *testing.T){
 v:=verdict{Schema:gpu.schema,SourceCommit:modelSource,BinarySHA:modelBinarySHA,Pass:true,
  Trial:trial{Pass:true,Checks:map[string]bool{"disabled_bar1_does_not_write":false,"enabled_bar1_target_payload":true,"fifo_get_advanced":true},TargetAfterNegative:"0x0",TargetAfterGPU:"0xbeefcafe",GPFIFOGet:1}}
 t0:=transcript{Events:goodDMA()}
 a,_:=json.Marshal(v);b,_:=json.Marshal(t0)
 if _,err:=validate(gpu,map[string][]byte{"verdict.json":a,gpu.transcript:b});err==nil{t.Fatal("failed negative accepted")}
}
