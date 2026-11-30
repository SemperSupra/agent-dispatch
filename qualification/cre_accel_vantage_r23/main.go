// CRE accelerator evidence replay: independently validates public QTest witness
// order and negative controls without granting hardware/runtime authority.
package main

import (
 "archive/zip"
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strconv"
 "strings"
)

const modelBinarySHA = "41ae53fc25a9ebc0c38621ca392bd9eb5f8e8f40e29fdf6fdf7d2414ef751c2e"
const modelSource = "1e835d58bbf9ad818047ceba2257f1dcbda3911b"

type spec struct { name, zipSHA, schema, transcript, run string }
var gpu = spec{"gpu-dma","7f5168b41800c2e0d67cd67e8fafecfe99058fad4e5e6fd205cbd2511c9114f8","cre.jfl.synthetic-gpfifo-semaphore/1","qtest-transcript.json","46335863342"}
var host = spec{"gpu-host1x","ee687800e9af685ff1ca57882f704842f16cc0ae246b9ae2cbdbc52f6fc322b4","cre.jfl.synthetic-gpfifo-host1x/1","qtest-gpfifo-trace.json","46336069081"}

type event struct { Command string `json:"command"`; Response string `json:"response"` }
type transcript struct {
 Events []event `json:"events"`
 FinalReturncode *int `json:"final_returncode"`
 FinalExit *int `json:"final_exit"`
}
type trial struct {
 Pass bool `json:"pass"`
 Checks map[string]bool `json:"checks"`
 TargetBefore uint64 `json:"target_before"`
 TargetAfterNegative string `json:"target_after_negative"`
 TargetAfterGPU string `json:"target_after_gpu_submit"`
 GPFIFOGet int `json:"gpfifo_get"`
 SyncBefore int `json:"syncpoint_before"`
 SyncDenied int `json:"syncpoint_with_bar1_disabled"`
 SyncAfter int `json:"syncpoint_after_synthetic_gpu_command"`
 ConsumedGet int `json:"consumed_gpfifo_get"`
}
type verdict struct {
 Schema string `json:"schema"`
 SourceCommit string `json:"source_commit"`
 Donor string `json:"donor"`
 BinarySHA string `json:"binary_sha256"`
 QEMUSHA string `json:"qemu_sha256"`
 Fidelity string `json:"fidelity"`
 Pass bool `json:"pass"`
 PhysicalFidelity bool `json:"physical_fidelity"`
 HardwareFidelity bool `json:"hardware_fidelity_verified"`
 Trial trial `json:"trial"`
}

type witness struct {
 Profile string `json:"profile"`
 NativeRun string `json:"nativePublicRun"`
 ZipSHA string `json:"artifactSha256"`
 VerdictSHA string `json:"verdictSha256"`
 TranscriptSHA string `json:"transcriptSha256"`
 Source string `json:"sourceCommit"`
 ExecutedQTestCommands int `json:"qtestEvents"`
 Vantages []string `json:"observedVantages"`
 Claim string `json:"claim"`
}

func sha(b []byte) string { h:=sha256.Sum256(b);return hex.EncodeToString(h[:]) }
func readZIP(path string,s spec)(map[string][]byte,error){
 b,e:=os.ReadFile(path);if e!=nil{return nil,e}
 if len(b)>10<<20||sha(b)!=s.zipSHA{return nil,errors.New("ARTIFACT_IDENTITY_MISMATCH")}
 z,e:=zip.NewReader(bytes.NewReader(b),int64(len(b)));if e!=nil{return nil,e}
 files:=map[string][]byte{}
 for _,f:=range z.File {
  if f.FileInfo().IsDir()||f.UncompressedSize64>1<<20||f.Name!=filepath.Base(f.Name){return nil,errors.New("ZIP_ENTRY_UNSAFE")}
  if _,exists:=files[f.Name];exists{return nil,errors.New("ZIP_DUPLICATE")}
  r,e:=f.Open();if e!=nil{return nil,e}
  data,e:=io.ReadAll(io.LimitReader(r,(1<<20)+1));r.Close();if e!=nil||len(data)>1<<20{return nil,errors.New("ZIP_READ_LIMIT")}
  files[f.Name]=data
 }
 if len(files)<2||len(files)>4||len(files["verdict.json"])==0||len(files[s.transcript])==0{return nil,errors.New("ARTIFACT_CONTENT_MISSING")}
 return files,nil
}
type expected struct {command string; value *uint64}
func num(v uint64)*uint64{return &v}
func checkTimeline(events []event,sequence []expected,forbidden map[string]bool) error {
 if len(events)<len(sequence)||len(events)>10000{return errors.New("EVENT_COUNT")}
 for _,e:=range events {
  if forbidden[e.Command] { return errors.New("FORBIDDEN_DIRECT_EFFECT") }
  if !strings.HasPrefix(e.Response,"OK") {return errors.New("QTEST_RESPONSE_NOT_OK")}
 }
 cursor:=0
 for _,w:=range sequence {
  matched:=false
  for cursor<len(events){
   e:=events[cursor];cursor++
   if e.Command!=w.command {continue}
   if w.value==nil {if e.Response=="OK"{matched=true;break};continue}
   f:=strings.Fields(e.Response)
   if len(f)!=2||f[0]!="OK"{continue}
   v,err:=strconv.ParseUint(f[1],0,64)
   if err==nil&&v==*w.value{matched=true;break}
  }
  if !matched{return fmt.Errorf("MISSING_ORDERED_WITNESS:%s",w.command)}
 }
 return nil
}

func validate(s spec,files map[string][]byte)(witness,error){
 var v verdict;var t transcript
 if err:=json.Unmarshal(files["verdict.json"],&v);err!=nil{return witness{},err}
 if err:=json.Unmarshal(files[s.transcript],&t);err!=nil{return witness{},err}
 if v.Schema!=s.schema||!v.Pass||v.PhysicalFidelity||v.HardwareFidelity||len(t.Events)==0{return witness{},errors.New("VERDICT_SCOPE_CONFLICT")}
 if t.FinalExit!=nil&&*t.FinalExit!=0{return witness{},errors.New("QEMU_RETIREMENT_FAILURE")}
 if t.FinalReturncode!=nil&&*t.FinalReturncode!=0{return witness{},errors.New("QEMU_RETIREMENT_FAILURE")}
 source:=v.SourceCommit; if source==""&&strings.HasSuffix(v.Donor,modelSource){source=modelSource}
 binary:=v.BinarySHA;if binary==""{binary=v.QEMUSHA}
 if source!=modelSource||binary!=modelBinarySHA{return witness{},errors.New("QEMU_SOURCE_UNBOUND")}
 gpuID:=expected{"readl 0x57000000",num(0x12b000a1)}
 sequence:=[]expected{gpuID}
 var vantages []string
 if s.name=="gpu-dma" {
  if !v.Trial.Pass||!v.Trial.Checks["disabled_bar1_does_not_write"]||
   !v.Trial.Checks["enabled_bar1_target_payload"]||!v.Trial.Checks["fifo_get_advanced"]||
   v.Trial.TargetAfterNegative!="0x0"||v.Trial.TargetAfterGPU!="0xbeefcafe"||v.Trial.GPFIFOGet!=1 {
   return witness{},errors.New("VERDICT_NEGATIVE_OR_EFFECT_INVALID")
  }
  sequence=append(sequence,
    expected{"writel 0x80007000 0x00000000",nil},
    expected{"readl 0x80007000",num(0)},
    expected{"writel 0x5800008c 0x00000001",nil},
    expected{"readl 0x80007000",num(0)},
    expected{"writel 0x5800008c 0x00000000",nil},
    expected{"writel 0x57002254 0x10000000",nil},
    expected{"writel 0x5800008c 0x00000001",nil},
    expected{"readl 0x80007000",num(0xbeefcafe)},
    expected{"readl 0x58000088",num(1)})
  vantages=[]string{"QTEST_CPU_MMIO_REQUEST","GPU_COMMAND_STATE_INFERRED","GUEST_RAM_READBACK","BAR1_REFUSAL_CONTROL"}
 } else if s.name=="gpu-host1x" {
  if v.Trial.SyncBefore!=0||v.Trial.SyncDenied!=0||v.Trial.SyncAfter!=1||v.Trial.ConsumedGet!=1{
   return witness{},errors.New("VERDICT_SYNC_CONFLICT")
  }
  sequence=append(sequence,
   expected{"writel 0x80006000 0x200100b2",nil},
   expected{"writel 0x80006004 0x00100001",nil},
   expected{"readl 0x50003084",num(0)},
   expected{"writel 0x5800008c 0x00000001",nil},
   expected{"readl 0x50003084",num(0)},
   expected{"writel 0x5800008c 0x00000000",nil},
   expected{"writel 0x57002254 0x10000000",nil},
   expected{"writel 0x5800008c 0x00000001",nil},
   expected{"readl 0x50003084",num(1)},
   expected{"readl 0x58000088",num(1)})
  vantages=[]string{"QTEST_CPU_MMIO_REQUEST","GPU_SYNCPOINT_ACTION_INFERRED","HOST1X_READBACK","BAR1_REFUSAL_CONTROL"}
 }else{return witness{},errors.New("UNKNOWN_PROFILE")}
 forbidden:=map[string]bool{
  "writel 0x80007000 0xbeefcafe":true,
  "writel 0x50003060 0x00000002":true,
 }
 if err:=checkTimeline(t.Events,sequence,forbidden);err!=nil{return witness{},err}
 return witness{Profile:s.name,NativeRun:s.run,ZipSHA:s.zipSHA,VerdictSHA:sha(files["verdict.json"]),
  TranscriptSHA:sha(files[s.transcript]),Source:modelSource,ExecutedQTestCommands:len(t.Events),
  Vantages:vantages,Claim:"PUBLIC_SYNTHETIC_QTEST_SINGLE_PROVIDER_TRACE_VERIFIED"},nil
}
type report struct{
 Schema string `json:"schema"`
 Mode string `json:"mode"`
 Results []witness `json:"results"`
 SameObservationProvider bool `json:"sameObservationProvider"`
 IndependentPhysicalSensor bool `json:"independentPhysicalSensor"`
 NativeCREConnected bool `json:"nativeCREConnected"`
 ModelArtifactFoundryRegistered bool `json:"modelArtifactFoundryRegistered"`
 HardwareParity bool `json:"hardwareParity"`
 FirmwaresExecuted bool `json:"proprietaryFirmwareExecuted"`
 EventLoss string `json:"eventLoss"`
 ClockDomain string `json:"clockDomain"`
 MutationAuthority string `json:"mutationAuthority"`
 }
func execute(pathGPU,pathHost string)(report,error){
 r:=report{Schema:"cre.accelerator-vantage-replay/v1",Mode:"OFFLINE_EXACT_PUBLIC_QTEST_RECEIPT_IMPORT",
  SameObservationProvider:true, IndependentPhysicalSensor:false, NativeCREConnected:false,
  ModelArtifactFoundryRegistered:false,HardwareParity:false,FirmwaresExecuted:false,
  EventLoss:"UNKNOWN_NO_CAPTURE_LOSS_COUNTER",ClockDomain:"ORDER_ONLY_PER_TRACE_NO_CROSS_RUN_CAUSAL_BRIDGE",
  MutationAuthority:"NONE"}
 for _,entry:=range []struct{s spec;path string}{{gpu,pathGPU},{host,pathHost}}{
  files,err:=readZIP(entry.path,entry.s);if err!=nil{return report{},fmt.Errorf("%s:%w",entry.s.name,err)}
  w,err:=validate(entry.s,files);if err!=nil{return report{},fmt.Errorf("%s:%w",entry.s.name,err)}
  r.Results=append(r.Results,w)
 }
 return r,nil
}
func main(){
 a:=flag.String("gpu","","previously verified public GPU DMA artifact ZIP")
 b:=flag.String("host1x","","previously verified public GPU Host1x artifact ZIP")
 out:=flag.String("out","","new JSON receipt path")
 flag.Parse()
 if *a==""||*b==""||*out==""{fmt.Fprintln(os.Stderr,"require -gpu -host1x -out");os.Exit(2)}
 r,err:=execute(*a,*b);if err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(2)}
 f,err:=os.OpenFile(*out,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(2)}
 enc:=json.NewEncoder(f);enc.SetIndent("","  ");err=enc.Encode(r)
 if closeErr:=f.Close();err==nil{err=closeErr}
 if err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(2)}
 fmt.Println("PASS_ACCELERATOR_SOURCE_TRACE_REPLAY")
}
