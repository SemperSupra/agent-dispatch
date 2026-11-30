// Copyright (c) 2026. CRE public research fixture.
// Simulated CESA TDMA observatory: source-derived registers, NOT silicon emulation.
// Caller and validator see separate host, internal and guest-read observations.
package main

import (
 "encoding/binary"
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
)

const FoundryDigest = "sha256:5b9aae9bcfcf01a63155838c994d026bd12dc4e9e91cde5ed50b1331e1a5123e"
const LinuxRevision = "adc218676eef25575469234709c2d87185ca223a"
const (
 RegCount uint32 = 0x800
 RegSrc uint32 = 0x810
 RegDst uint32 = 0x820
 RegNext uint32 = 0x830
 RegControl uint32 = 0x840
 RegError uint32 = 0x8c8
 RegInterrupt uint32 = 0xde20
 RegInterruptMask uint32 = 0xde24
 Enable uint32 = 1 << 12
 DMAComplete uint32 = 1 << 7
)
var Denied = errors.New("accelerator fixture capability denied")

type Event struct {
 Sequence int `json:"sequence"`
 Layer string `json:"layer"`
 Operation string `json:"operation"`
 Address uint32 `json:"address,omitempty"`
 Value uint32 `json:"value,omitempty"`
 Src uint32 `json:"src,omitempty"`
 Dst uint32 `json:"dst,omitempty"`
 Count uint32 `json:"count,omitempty"`
 Outcome string `json:"outcome"`
 Artifact string `json:"artifact"`
}
type Device struct {
 mem []byte
 regs map[uint32]uint32
 events []Event
}
func New() *Device {
 d:=&Device{mem:make([]byte,0x400),regs:map[uint32]uint32{}}
 binary.LittleEndian.PutUint32(d.mem[0x80:0x84],0xBEEFCAFE)
 return d
}
func (d *Device) log(e Event) {
 e.Sequence=len(d.events)+1
 e.Artifact=FoundryDigest
 d.events=append(d.events,e)
}
func admittedReg(r uint32) bool {
 switch r {
 case RegCount,RegSrc,RegDst,RegNext,RegControl,RegError,RegInterrupt,RegInterruptMask:
  return true
 default:return false
 }
}
func validMem(base,n uint32) bool {
 return n>0 && n<=16 && base<=0x400 && n<=0x400-base
}
// WriteRegister is a synthetic host control, not a QEMU guest device MMIO.
func (d *Device) WriteRegister(reg,value uint32) error {
 if !admittedReg(reg) || (reg!=RegSrc && reg!=RegDst && reg!=RegCount &&
                           reg!=RegControl && reg!=RegInterruptMask) {
  d.log(Event{Layer:"host-command",Operation:"mmio_write",Address:reg,Value:value,Outcome:"DENIED"})
  return Denied
 }
 if reg==RegCount && value>16 {
  d.log(Event{Layer:"host-command",Operation:"mmio_write",Address:reg,Value:value,Outcome:"DENIED"})
  return Denied
 }
 if reg==RegControl && value & ^Enable != 0 {
  d.log(Event{Layer:"host-command",Operation:"mmio_write",Address:reg,Value:value,Outcome:"DENIED"})
  return Denied
 }
 if reg==RegControl && value&Enable!=0 {
  src,dst,count:=d.regs[RegSrc],d.regs[RegDst],d.regs[RegCount]
  if !validMem(src,count)||!validMem(dst,count)||(src<dst+count && dst<src+count) {
   d.log(Event{Layer:"host-command",Operation:"mmio_write",Address:reg,Value:value,Outcome:"DENIED"})
   return Denied
  }
 }
 d.regs[reg]=value
 d.log(Event{Layer:"host-command",Operation:"mmio_write",Address:reg,Value:value,Outcome:"ACCEPTED"})
 if reg==RegControl && value&Enable!=0 {
  src,dst,count:=d.regs[RegSrc],d.regs[RegDst],d.regs[RegCount]
  copy(d.mem[dst:dst+count],d.mem[src:src+count])
  d.log(Event{Layer:"accelerator-internal-fixture",Operation:"tdma_copy",Src:src,Dst:dst,Count:count,Outcome:"SIMULATED"})
  d.regs[RegInterrupt]|=DMAComplete
  d.log(Event{Layer:"accelerator-internal-fixture",Operation:"completion_bit",Address:RegInterrupt,Value:DMAComplete,Outcome:"SIMULATED"})
 }
 return nil
}
func (d *Device) ReadRegister(reg uint32)(uint32,error){
 if !admittedReg(reg){
  d.log(Event{Layer:"host-observer",Operation:"mmio_read",Address:reg,Outcome:"DENIED"})
  return 0,Denied
 }
 val:=d.regs[reg]
 d.log(Event{Layer:"host-observer",Operation:"mmio_read",Address:reg,Value:val,Outcome:"OBSERVED"})
 return val,nil
}
func (d *Device) ReadGuestMemory(addr uint32)(uint32,error){
 if addr!=0x100{
  d.log(Event{Layer:"guest-memory-observer",Operation:"read32",Address:addr,Outcome:"DENIED"})
  return 0,Denied
 }
 v:=binary.LittleEndian.Uint32(d.mem[addr:addr+4])
 d.log(Event{Layer:"guest-memory-observer",Operation:"read32",Address:addr,Value:v,Outcome:"OBSERVED"})
 return v,nil
}
func (d *Device) Events() []Event { return append([]Event(nil),d.events...) }

// Verify is an independent reduction of the event stream and rejects direct
// host fabrication of the claimed guest-memory or completion effects.
// F1/F2 hardware evidence needs true outside-QEMU validation; this is F0 only.
func Verify(events []Event,expected uint32) error {
 if len(events)!=8 {return errors.New("unexpected observation count")}
 for i,e:=range events {
  if e.Sequence!=i+1 || e.Artifact!=FoundryDigest{return errors.New("sequence/artifact identity not bound")}
  if e.Outcome=="DENIED" {return errors.New("denied actuator in positive evidence")}
  if e.Layer=="host-command" && e.Operation!="mmio_write" {return errors.New("host invented effect")}
 }
 desired:=[]struct{ layer,operation string; address,value uint32 }{
  {"host-command","mmio_write",RegSrc,0x80},
  {"host-command","mmio_write",RegDst,0x100},
  {"host-command","mmio_write",RegCount,4},
  {"host-command","mmio_write",RegControl,Enable},
  {"accelerator-internal-fixture","tdma_copy",0,0},
  {"accelerator-internal-fixture","completion_bit",RegInterrupt,DMAComplete},
  {"guest-memory-observer","read32",0x100,expected},
  {"host-observer","mmio_read",RegInterrupt,DMAComplete},
 }
 for i,want:=range desired {
  e:=events[i]
  if e.Layer!=want.layer||e.Operation!=want.operation||
      e.Address!=want.address||e.Value!=want.value{
   return fmt.Errorf("event %d does not match expected causal layer",i)
  }
  if i==4&&(e.Src!=0x80||e.Dst!=0x100||e.Count!=4||e.Outcome!="SIMULATED"){
   return errors.New("accelerator internal descriptor evidence forged")
  }
  if i<4 && e.Outcome!="ACCEPTED"{return errors.New("host request not accepted")}
  if i>=6&&e.Outcome!="OBSERVED"{return errors.New("external witness not independent read")}
 }
 return nil
}
type FoundryRecord struct {
 ArtifactIdentity struct {Kind string `json:"kind"`;Digest string `json:"digest"`} `json:"artifact_identity"`
 Upstream struct {Repository string `json:"repository"`;ExactRevision string `json:"exact_revision"`} `json:"upstream"`
 Files []struct {Path string `json:"path"`;SHA string `json:"sha256"`} `json:"files"`
 Redistribution struct {PublicPublishAllowed bool `json:"public_publish_allowed"`} `json:"redistribution"`
}
func BindFoundry(path string) error {
 b,err:=os.ReadFile(path);if err!=nil{return err}
 var rec FoundryRecord
 if err=json.Unmarshal(b,&rec);err!=nil{return err}
 if rec.ArtifactIdentity.Kind!="content-manifest"||
    rec.ArtifactIdentity.Digest!=FoundryDigest||
    rec.Upstream.ExactRevision!=LinuxRevision||
    rec.Upstream.Repository!="torvalds/linux"||
    len(rec.Files)!=6||rec.Redistribution.PublicPublishAllowed{
  return errors.New("source MAF identity or public-publish state not admitted")
 }
 return nil
}
type Receipt struct {
 Schema string `json:"schema"`
 Verdict string `json:"verdict"`
 MAFIdentity string `json:"maf_identity"`
 SourceLinux string `json:"source_linux_revision"`
 ObservedGuestValue string `json:"observed_guest_value"`
 Scope string `json:"claim_ceiling"`
 NativeCREConnected bool `json:"native_cre_runtime_connected"`
 ActualCESAExecuted bool `json:"actual_cesa_hardware_emulated"`
 PhysicalHardware bool `json:"physical_hardware"`
 Events []Event `json:"events"`
}
func Scenario()(Receipt,error){
 r:=Receipt{Schema:"cre.accelerator.cesa-transport-fixture/1",Scope:"SIMULATED_SOURCE_BOUND_MMIO_DMA_EVENT_CHAIN_ONLY",
  MAFIdentity:FoundryDigest,SourceLinux:LinuxRevision,NativeCREConnected:false,
  ActualCESAExecuted:false,PhysicalHardware:false,Verdict:"NOT_RUN"}
 d:=New()
 for _,p:=range [][2]uint32{{RegSrc,0x80},{RegDst,0x100},{RegCount,4},{RegControl,Enable}}{
  if err:=d.WriteRegister(p[0],p[1]);err!=nil{return r,err}
 }
 value,err:=d.ReadGuestMemory(0x100);if err!=nil{return r,err}
 if _,err=d.ReadRegister(RegInterrupt);err!=nil{return r,err}
 r.Events=d.Events()
 if err=Verify(r.Events,0xBEEFCAFE);err!=nil{return r,err}
 if value!=0xBEEFCAFE{return r,errors.New("guest readback failed")}
 r.ObservedGuestValue="0xbeefcafe"
 r.Verdict="PASS_SYNTHETIC_CESA_THREE_LAYER_OBSERVATORY_ONLY"
 return r,nil
}
func main(){
 root:=os.Getenv("CRE_CESA_R18_OUTPUT");if root==""{root="/tmp/cre-cesa-r18"}
 if err:=os.MkdirAll(root,0700);err!=nil{panic(err)}
 out:=Receipt{Schema:"cre.accelerator.cesa-transport-fixture/1",Verdict:"BLOCKED"}
 var err error
 source:=os.Getenv("CRE_MAF_ADOPTION")
 if source==""{err=errors.New("no source-backed Foundry receipt")}
 if err==nil{err=BindFoundry(source)}
 if err==nil{out,err=Scenario()}
 if err!=nil{fmt.Fprintln(os.Stderr,err)}
 b,_:=json.MarshalIndent(out,"","  ")
 _=os.WriteFile(filepath.Join(root,"cesa-vantage.json"),append(b,'\n'),0600)
 fmt.Printf("verdict=%s observed=%s event_count=%d\n",out.Verdict,out.ObservedGuestValue,len(out.Events))
 if err!=nil{os.Exit(1)}
}
