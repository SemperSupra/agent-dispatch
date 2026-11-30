// SPDX-License-Identifier: MIT
// Model-only read-only Nano nvgpu ioctl initialization preflight.
// No kernel ioctl, guest driver, hardware, DMA, or CRE backend is invoked.
package main

import (
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "os"
 "path/filepath"
)
const schema = "cre.gpu.r04.synthetic-nvgpu-preflight/1"
const profile = "t210-p3448-nano-gm20b-synthetic"
const incarnation = "synthetic-gm20b-0001"
const epoch = uint64(7)
const windowBase = uint64(0x10000)
const windowLimit = uint64(0x20000)

type Step struct {
 Operation string
 RoleRequested string
 Incarnation string
 Epoch uint64
 GPUVirtualAddress uint64
 ByteCount uint64
}
type Scenario struct {
 Schema string
 Profile string
 Incarnation string
 Epoch uint64
 Steps []Step
}
type Evidence struct {
 Ordinal int
 Operation string
 Status string
 Reason string
 Modeled bool
 ObservedHostEffect bool
 GuestDriverExecuted bool
 CREAuthorized bool
}
type Result struct {
 Schema string
 Profile string
 Incarnation string
 Epoch uint64
 Events []Evidence
 FinalVerdict string
 SupportedMode string
 HostMemoryWrites int
 ExecutedIOCTLs int
 PhysicalGPUObserved bool
 GuestDriverInitialized bool
 ProtectionMode string
}

type state struct {
 control bool
 characteristics bool
 channel bool
 addressSpace bool
 bound bool
 mapped bool
 gpfifo bool
}
func condition(st *state, step Step) (string,string) {
 if step.Incarnation!=incarnation || step.Epoch!=epoch {return "DENIED","STALE_OR_FOREIGN_PROCESS"}
 if step.RoleRequested!="owner" && step.Operation!="GET_CHARACTERISTICS" {
  return "DENIED","REQUESTED_ROLE_NOT_ADMITTED"
 }
 switch step.Operation {
 case "OPEN_GPU_CTRL":
  if st.control {return "DENIED","DUPLICATE_OPEN"}
  st.control=true
 case "GET_CHARACTERISTICS":
  if !st.control {return "DENIED","CONTROL_DEVICE_NOT_OPEN"}
  st.characteristics=true
 case "OPEN_CHANNEL":
  if !st.characteristics {return "DENIED","GPU_PROFILE_NOT_QUERIED"}
  if st.channel {return "DENIED","DUPLICATE_CHANNEL"}
  st.channel=true
 case "ALLOC_AS":
  if !st.channel {return "DENIED","NO_CHANNEL"}
  st.addressSpace=true
 case "BIND_CHANNEL":
  if !st.addressSpace {return "DENIED","NO_ADDRESS_SPACE"}
  st.bound=true
 case "MAP_BUFFER_EX":
  if !st.bound {return "DENIED","NO_BOUND_CHANNEL"}
  addr,size:=step.GPUVirtualAddress,step.ByteCount
  if addr<windowBase || size==0 || size>4096 || addr>=windowLimit ||
    size>windowLimit-addr || (addr%4096)!=0 {
   return "DENIED","UNSUPPORTED_OR_UNPROTECTED_MAPPING"
  }
  st.mapped=true
 case "ALLOC_GPFIFO":
  if !st.mapped {return "DENIED","NO_VERIFIED_VIRTUAL_MAPPING"}
  st.gpfifo=true
 case "SUBMIT_GPFIFO":
  if !st.gpfifo {return "DENIED","NO_GPFIFO"}
  return "DENIED","EXECUTION_BACKEND_NOT_ADMITTED"
 default:
  return "DENIED","UNKNOWN_IOCTL_OR_OPERATION"
 }
 return "MODELED_ONLY","NO_NATIVE_IOCTL_OR_HARDWARE_EFFECT"
}
func execute(sc Scenario) Result {
 result:=Result{Schema:schema,Profile:sc.Profile,Incarnation:sc.Incarnation,
  Epoch:sc.Epoch,Events:[]Evidence{},FinalVerdict:"REFUSED_INVALID_SCENARIO",
  SupportedMode:"SYNTHETIC_GUEST_PREFLIGHT_ONLY",
  ProtectionMode:"DETERMINISTIC_PLAN_GUARDS_NOT_CRE_OR_HOST_ENFORCEMENT"}
 if sc.Schema!=schema || sc.Profile!=profile || sc.Incarnation!=incarnation || sc.Epoch!=epoch || len(sc.Steps)==0 || len(sc.Steps)>24 {
  result.FinalVerdict="REFUSED_SCENARIO_IDENTITY_OR_BUDGET"
  result.Events=append(result.Events,Evidence{Ordinal:0,Operation:"PREFLIGHT",Status:"DENIED",Reason:"SCENARIO_IDENTITY_OR_BUDGET"})
  return result
 }
 st:=state{}
 for i,step:=range sc.Steps {
  status,why:=condition(&st,step)
  result.Events=append(result.Events,Evidence{Ordinal:i,Operation:step.Operation,
   Status:status,Reason:why,Modeled:status=="MODELED_ONLY"})
  if status!="MODELED_ONLY" {
   result.FinalVerdict="REFUSED_"+why
   return result
  }
 }
 result.FinalVerdict="MODELED_ONLY_NO_NATIVE_IOCTL_EXECUTION"
 return result
}
func mk(name string) Scenario {
 steps:=[]Step{}
 appendStep:=func(op string){steps=append(steps,Step{Operation:op,RoleRequested:"owner",Incarnation:incarnation,Epoch:epoch})}
 for _,op:=range []string{"OPEN_GPU_CTRL","GET_CHARACTERISTICS","OPEN_CHANNEL","ALLOC_AS","BIND_CHANNEL"}{appendStep(op)}
 steps=append(steps,Step{Operation:"MAP_BUFFER_EX",RoleRequested:"owner",
  Incarnation:incarnation,Epoch:epoch,GPUVirtualAddress:windowBase,ByteCount:4096})
 appendStep("ALLOC_GPFIFO")
 appendStep("SUBMIT_GPFIFO")
 sc:=Scenario{Schema:schema,Profile:profile,Incarnation:incarnation,Epoch:epoch,Steps:steps}
 switch name {
 case "nominal":
 case "unknown":sc.Steps[7].Operation="CUDA_UNKNOWN_IOCTL"
 case "stale":sc.Steps[2].Epoch--
 case "cross-process":sc.Steps[3].Incarnation="foreign-process"
 case "wrong-role":sc.Steps[4].RoleRequested="agent"
 case "overflow":sc.Steps[5].GPUVirtualAddress=windowLimit-4096;sc.Steps[5].ByteCount=8192
 case "no-map":sc.Steps=sc.Steps[:4:4];sc.Steps=append(sc.Steps,Step{Operation:"SUBMIT_GPFIFO",RoleRequested:"owner",Incarnation:incarnation,Epoch:epoch})
 case "wrong-profile":sc.Profile="virtual-rtx4090"
 default:sc.Schema="unsupported-scenario"
 }
 return sc
}
func run(out string) error {
 if err:=os.MkdirAll(out,0755);err!=nil{return err}
 fixtures:=[]string{"nominal","unknown","stale","cross-process","wrong-role","overflow","no-map","wrong-profile"}
 receipts:=map[string]Result{}
 for _,name:=range fixtures {
  result:=execute(mk(name))
  if len(result.Events)==0||result.HostMemoryWrites!=0||result.ExecutedIOCTLs!=0||result.PhysicalGPUObserved||result.GuestDriverInitialized {
   return errors.New("invalid or falsely privileged result")
  }
  if name=="nominal" && result.FinalVerdict!="REFUSED_EXECUTION_BACKEND_NOT_ADMITTED"{return fmt.Errorf("nominal submit wasn't denied: %s",result.FinalVerdict)}
  if name!="nominal" && result.FinalVerdict==""{return fmt.Errorf("empty negative verdict %s",name)}
  receipts[name]=result
 }
 raw,err:=json.MarshalIndent(map[string]any{"schema":schema,"results":receipts,
  "simulation_authority":"NONE; caller requested role is untrusted",
  "backend_admitted":false,"live_CRE_control":false,
  "driver_ioctl_numbers_implemented":false}, "", "  ")
 if err!=nil{return err}
 if err:=os.WriteFile(filepath.Join(out,"guest-preflight.json"),append(raw,byte(10)),0644);err!=nil{return err}
 fmt.Println("NVGPU_GUEST_PREFLIGHT_PASS 8 bounded fixtures, submit refused, zero native ioctls and zero physical effects")
 return nil
}
func main(){p:=flag.String("out","out","bounded receipt destination");flag.Parse();if err:=run(*p);err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}}
