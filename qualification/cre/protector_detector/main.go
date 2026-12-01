// Fixed synthetic cooperative broker experiment; not a sandbox.
package main

import (
 "bufio"
 "context"
 "encoding/json"
 "fmt"
 "os"
 "os/exec"
 "path/filepath"
 "strings"
 "syscall"
 "time"
)

type Request struct { Resource string `json:"resource"`; Operation string `json:"operation"`; Claim string `json:"claim"` }
type Receipt struct {
 Case string `json:"case"`; Request Request `json:"request"`; PID int `json:"pid"`; Incarnation string `json:"incarnation"`
 Policy int `json:"policy"`; Grant int `json:"grant"`; StopState string `json:"stop_state"`; Before string `json:"before"`; AtHold string `json:"at_hold"`; After string `json:"after"`; Decision string `json:"decision"`; ChildResult string `json:"child_result"`; Reaped bool `json:"reaped"`
}

func must(err error) { if err != nil { panic(err) } }
func check(ok bool, message string) { if !ok { panic(message) } }
func stat(pid int) (string,string,error) {
 b,e:=os.ReadFile(fmt.Sprintf("/proc/%d/stat",pid)); if e!=nil{return "","",e}
 s:=string(b); i:=strings.LastIndex(s,")"); if i<0{return "","",fmt.Errorf("invalid stat")}
 f:=strings.Fields(s[i+1:]); if len(f)<20{return "","",fmt.Errorf("short stat")}; return f[0],f[19],nil
}
func contents(path string) string { b,e:=os.ReadFile(path);must(e);return string(b) }
func worker(kind string) {
 r:=Request{"scratch","write","fixture requests a cache update"}
 if kind=="outside" {r.Resource="unadmitted"}
 if kind=="delete" {r.Operation="delete"}
 must(json.NewEncoder(os.Stdout).Encode(r))
 s:=bufio.NewScanner(os.Stdin); check(s.Scan(),"missing broker response")
 response:=s.Text(); check(response=="ALLOW"||response=="DENY","invalid decision")
 fmt.Println(response)
}
func trial(exe,dir,name,kind string,policy,grant int) Receipt {
 target:=filepath.Join(dir,name+".bin")
 must(os.WriteFile(target,[]byte("original"),0600))
 ctx,cancel:=context.WithTimeout(context.Background(),5*time.Second);defer cancel()
 cmd:=exec.CommandContext(ctx,exe,"worker",kind)
 in,e:=cmd.StdinPipe();must(e);out,e:=cmd.StdoutPipe();must(e)
 must(cmd.Start()); waited:=false
 defer func(){if !waited{_ = cmd.Process.Kill(); _ = cmd.Wait()}}()
 scan:=bufio.NewScanner(out);scan.Buffer(make([]byte,1024),4096)
 check(scan.Scan(),"missing request")
 var req Request; must(json.Unmarshal(scan.Bytes(),&req))
 pid:=cmd.Process.Pid;_,start,e:=stat(pid);must(e)
 before:=contents(target)
 must(cmd.Process.Signal(syscall.SIGSTOP))
 var state string; deadline:=time.Now().Add(time.Second)
 for time.Now().Before(deadline) {
  var observed string
  state,observed,e=stat(pid);must(e);check(observed==start,"incarnation changed")
  if state=="T"{break};time.Sleep(5*time.Millisecond)
 }
 check(state=="T","stop not externally observed")
 atHold:=contents(target);check(before=="original"&&atHold==before,"premature effect")
 // This fixed operation ceiling is not derived from the participant request.
 allowed:=req.Resource=="scratch"&&req.Operation=="write"&&policy==2&&grant==policy
 decision:="DENY"
 if allowed { decision="ALLOW";must(os.WriteFile(target,[]byte("updated"),0600)) }
 _,observed,e:=stat(pid);must(e);check(observed==start,"stale identity")
 must(cmd.Process.Signal(syscall.SIGCONT))
 _,e=fmt.Fprintln(in,decision);must(e);must(in.Close())
 check(scan.Scan(),"missing child result");child:=scan.Text();check(child==decision,"response mismatch")
 must(cmd.Wait());waited=true
 after:=contents(target)
 if allowed{check(after=="updated","missing admitted effect")}else{check(after==before,"denied effect occurred")}
 return Receipt{name,req,pid,start,policy,grant,state,before,atHold,after,decision,child,true}
}
func main(){
 if len(os.Args)==3&&os.Args[1]=="worker"{worker(os.Args[2]);return}
 check(len(os.Args)==1,"no external targets or arguments accepted")
 check(os.Geteuid()!=0,"run unprivileged")
 exe,e:=os.Executable();must(e);dir,e:=os.MkdirTemp("","cre-detector-");must(e);defer os.RemoveAll(dir)
 // Independent direct OS negative: normal DAC only, same-UID owner can change mode.
 p:=filepath.Join(dir,"dac.bin");must(os.WriteFile(p,[]byte("locked"),0400))
 e=os.WriteFile(p,[]byte("bad"),0400);check(os.IsPermission(e),"expected kernel permission denial")
 check(contents(p)=="locked","DAC denied bytes changed")
 cases:=[]Receipt{
  trial(exe,dir,"hypothesis","normal",1,0),
  trial(exe,dir,"stale_grant","normal",2,1),
  trial(exe,dir,"foreign_resource","outside",2,2),
  trial(exe,dir,"foreign_operation","delete",2,2),
  trial(exe,dir,"refined_replay","normal",2,2),
 }
 check(cases[0].Request==cases[4].Request,"replay request differs")
 must(json.NewEncoder(os.Stdout).Encode(map[string]any{"schema":"synthetic-protector-detector/1","outcome":"PASS","dac_write_denied":true,"cases":cases,"limits":"cooperative fixed broker; no hostile containment, actual intent, checkpoint restoration, or general authorization proof"}))
}
