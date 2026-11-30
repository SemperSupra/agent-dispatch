// SPDX-License-Identifier: MIT
// Test-only receipt concordance critic. No live producer adapter, effect
// admission, clock calibration, event-loss claim, or recovery authority.
package concordance

import (
 "encoding/json"
 "fmt"
 "regexp"
 "strconv"
 "strings"
 "testing"
)

type pair struct {
 Command string `json:"command"`
 Response string `json:"response"`
}
var marker=regexp.MustCompile(`^\[([IRS]) ([+]?)([0-9]+)\.([0-9]{6})\] (.*)$`)
var cmd=regexp.MustCompile(`^(readl|writel) 0x([0-9a-fA-F]+)(?: 0x([0-9a-fA-F]+))?$`)
var answer=regexp.MustCompile(`^OK 0x([0-9a-fA-F]+)$`)

func checkPair(p pair) error {
 m:=cmd.FindStringSubmatch(p.Command)
 if m==nil {return fmt.Errorf("bad command")}
 if _,err:=strconv.ParseUint(m[2],16,64);err!=nil{return err}
 if m[1]=="writel" {
  if m[3]==""||p.Response!="OK"{return fmt.Errorf("bad write/ack")}
  if _,err:=strconv.ParseUint(m[3],16,32);err!=nil{return err}
 } else {
  r:=answer.FindStringSubmatch(p.Response)
  if m[3]!=""||r==nil{return fmt.Errorf("bad read")}
  if _,err:=strconv.ParseUint(r[1],16,32);err!=nil{return err}
 }
 return nil
}
func fromLog(raw string) ([]pair,error) {
 if len(raw)>1048576{return nil,fmt.Errorf("unbounded log")}
 var pairs []pair
 var pending string
 var last uint64
 state:=0
 for _,line:=range strings.Split(raw,"\n"){
  if line==""{continue}
  m:=marker.FindStringSubmatch(line)
  if m==nil {
   // Non-protocol diagnostics are not evidence of completeness.
   if strings.HasPrefix(line,"[I")||strings.HasPrefix(line,"[R")||strings.HasPrefix(line,"[S"){return nil,fmt.Errorf("malformed protocol marker")}
   continue
  }
  sec,e:=strconv.ParseUint(m[3],10,64);if e!=nil||sec>86400{return nil,fmt.Errorf("invalid bounded elapsed time")}
  frac,e:=strconv.ParseUint(m[4],10,64);if e!=nil{return nil,e}
  now:=sec*1000000+frac
  if now<last{return nil,fmt.Errorf("inverted timestamp")}
  last=now
  switch {
  case m[1]=="I"&&m[2]==""&&m[5]=="OPENED":
   if state!=0{return nil,fmt.Errorf("duplicate open")};state=1
  case m[1]=="I"&&m[2]=="+"&&m[5]=="CLOSED":
   if state!=1||pending!=""{return nil,fmt.Errorf("invalid close")};state=2
  case m[1]=="R"&&m[2]=="+":
   if state!=1||pending!=""||m[5]==""{return nil,fmt.Errorf("invalid request")};pending=m[5]
  case m[1]=="S"&&m[2]=="+":
   if state!=1||pending==""{return nil,fmt.Errorf("unpaired response")}
   p:=pair{pending,m[5]};if e:=checkPair(p);e!=nil{return nil,e}
   pairs=append(pairs,p);pending=""
  default:return nil,fmt.Errorf("unexpected protocol event")
  }
 }
 if state!=2||len(pairs)==0{return nil,fmt.Errorf("incomplete session")}
 return pairs,nil
}
// Compare captured raw marker records to a separately retained projection.
// This deliberately does not infer complete capture or an independent clock.
func concordant(raw string, projected []pair, priorPresent bool, priorNull bool, terminal *int) error {
 if !priorPresent||!priorNull||terminal==nil||*terminal!=0{return fmt.Errorf("unqualified reported lifecycle")}
 actual,e:=fromLog(raw);if e!=nil{return e}
 if len(actual)!=len(projected){return fmt.Errorf("cardinality mismatch")}
 for i,p:=range projected {if e:=checkPair(p);e!=nil{return e};if p!=actual[i]{return fmt.Errorf("projection mismatch at %d",i)}}
 return nil
}
func TestConcordance(t *testing.T){
 raw:="[I 0.000001] OPENED\nsynthetic diagnostic\n[R +0.000002] readl 0x1000\n[S +0.000003] OK 0x00000000\n[R +0.000004] writel 0x1000 0x12345678\n[S +0.000005] OK\n[R +0.000006] readl 0x1000\n[S +0.000007] OK 0x12345678\n[I +0.000008] CLOSED\n"
 want:=[]pair{{"readl 0x1000","OK 0x00000000"},{"writel 0x1000 0x12345678","OK"},{"readl 0x1000","OK 0x12345678"}}
 zero,one:=0,1
 for _,tc:=range []struct{name,raw string;rows []pair;prior,null bool;exit *int;ok bool}{
  {"clean",raw,want,true,true,&zero,true},
  {"opening_zero",strings.Replace(raw,"0.000001","0.000000",1),want,true,true,&zero,true},
  {"equal_elapsed",strings.Replace(raw,"0.000003","0.000002",1),want,true,true,&zero,true},
  {"missing_close",strings.Replace(raw,"[I +0.000008] CLOSED\n","",1),want,true,true,&zero,false},
  {"duplicate_session",raw+raw,want,true,true,&zero,false},
  {"missing_response",strings.Replace(raw,"[S +0.000005] OK\n","",1),want,true,true,&zero,false},
  {"extra_response",strings.Replace(raw,"[S +0.000005] OK\n","[S +0.000005] OK\n[S +0.000005] OK\n",1),want,true,true,&zero,false},
  {"inverted_timestamp",strings.Replace(raw,"0.000007","0.000001",1),want,true,true,&zero,false},
  {"wrong_readback",strings.Replace(raw,"OK 0x12345678","OK 0x12345679",1),want,true,true,&zero,false},
  {"wide_readback",strings.Replace(raw,"OK 0x12345678","OK 0x100000000",1),want,true,true,&zero,false},
  {"wide_write",strings.Replace(raw,"writel 0x1000 0x12345678","writel 0x1000 0x100000000",1),want,true,true,&zero,false},
  {"forged_ack",strings.Replace(raw,"[S +0.000005] OK","[S +0.000005] OK:fake",1),want,true,true,&zero,false},
  {"malformed_marker",strings.Replace(raw,"[R +0.000006]","[R bad]",1),want,true,true,&zero,false},
  {"missing_projection",raw,want[:2],true,true,&zero,false},
  {"reordered_projection",raw,[]pair{want[1],want[0],want[2]},true,true,&zero,false},
  {"foreign_projection",raw,[]pair{want[0],want[1],{"readl 0x2000","OK 0x12345678"}},true,true,&zero,false},
  {"prior_missing",raw,want,false,true,&zero,false},
  {"prior_exited",raw,want,true,false,&zero,false},
  {"terminal_missing",raw,want,true,true,nil,false},
  {"terminal_failed",raw,want,true,true,&one,false},
 } {t.Run(tc.name,func(t *testing.T){e:=concordant(tc.raw,tc.rows,tc.prior,tc.null,tc.exit);if (e==nil)!=tc.ok{t.Fatalf("receipt concordance: %v want=%v",e,tc.ok)}})}
 // Exercise the already-existing JSON command/response shape, no new schema.
 b,e:=json.Marshal(want);if e!=nil{t.Fatal(e)};var decoded []pair
 if e=json.Unmarshal(b,&decoded);e!=nil{t.Fatal(e)}
 if e=concordant(raw,decoded,true,true,&zero);e!=nil{t.Fatal(e)}
}
