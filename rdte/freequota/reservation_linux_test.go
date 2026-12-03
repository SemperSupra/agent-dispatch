//go:build linux

package quota

import (
 "os"
 "os/exec"
 "path/filepath"
 "strconv"
 "sync"
 "testing"
 "time"
)

func TestReservationRace(t *testing.T){
 s,p:=base();store:=Store{Dir:t.TempDir()}
 if err:=store.Init(s);err!=nil{t.Fatal(err)}
 var wg sync.WaitGroup;results:=make(chan Decision,32);fail:=make(chan error,32)
 for i:=0;i<32;i++{wg.Add(1);go func(i int){defer wg.Done()
  q:=Proposal{AttemptID:"race-"+strconv.Itoa(i),Units:p.Units};d,e:=store.Reserve(1,s.Now,q);results<-d;fail<-e
 }(i)}
 wg.Wait();close(results);close(fail)
 wins:=0;for d:=range results{if d.Feasible{wins++}};for e:=range fail{if e!=nil{t.Fatal(e)}}
 if wins!=1{t.Fatalf("winners %d",wins)}
 l,e:=store.Read();if e!=nil{t.Fatal(e)}
 if l.Version!=2||len(l.Attempts)!=1||l.Snapshot.Windows[0].Reserved!=1||l.Snapshot.Windows[1].Reserved!=300{t.Fatalf("%+v",l)}
 if d,e:=store.Reserve(2,s.Now,Proposal{AttemptID:l.Active,Units:p.Units});e!=nil||d.Feasible||d.Reason!="DUPLICATE_ATTEMPT"{t.Fatalf("replay %+v %v",d,e)}
 if e=store.Complete(2,l.Active,false,s.Now,time.Time{});e==nil{t.Fatal("unknown terminal released")}
 l2,e:=store.Read();if e!=nil||l2.Active!=l.Active||l2.Version!=2{t.Fatal("unknown completion changed state")}
 if e=store.Complete(2,l.Active,true,s.Now,s.Now.Add(3*time.Minute));e!=nil{t.Fatal(e)}
 l,e=store.Read();if e!=nil{t.Fatal(e)}
 if l.Version!=3||l.Active!=""||l.Snapshot.Windows[0].Remaining!=49||l.Snapshot.Windows[1].Remaining!=9700||l.Snapshot.Windows[0].QualificationCharged!=1{t.Fatalf("%+v",l)}
 d,e:=store.Reserve(3,s.Now.Add(2*time.Minute),Proposal{AttemptID:"next",Units:p.Units});if e!=nil||d.Reason!="PROVIDER_COOLDOWN"{t.Fatalf("%+v %v",d,e)}
 d,e=store.Reserve(3,s.Now.Add(3*time.Minute),Proposal{AttemptID:"next",Units:p.Units});if e!=nil||!d.Feasible{t.Fatalf("%+v %v",d,e)}
 l,e=store.Read();if e!=nil{t.Fatal(e)}
 if e=store.Complete(l.Version,"next",true,s.Now.Add(3*time.Minute),time.Time{});e!=nil{t.Fatal(e)}
 l,e=store.Read();if e!=nil{t.Fatal(e)}
 d,e=store.Reserve(l.Version,s.Now.Add(4*time.Minute),Proposal{AttemptID:"burst",Units:p.Units});if e!=nil||d.Feasible||d.Reason!="SLICE_CAP:shared-requests/day"{t.Fatalf("%+v %v",d,e)}
 if err:=store.Init(s);err==nil{t.Fatal("reinit admitted")}
}

func TestReserveProcessHelper(t *testing.T){
 dir:=os.Getenv("QUOTA_TEST_DIRECTORY");if dir==""{return}
 s,p:=base();p.AttemptID=os.Getenv("QUOTA_TEST_ID")
 d,e:=(Store{Dir:dir}).Reserve(1,s.Now,p)
 if e!=nil{os.Exit(3)}
 if d.Feasible{os.Exit(0)}
 if d.Reason!="STALE_VERSION"{os.Exit(4)}
 os.Exit(2)
}
func TestIndependentProcessesAndRecovery(t *testing.T){
 s,p:=base();dir:=t.TempDir();store:=Store{Dir:dir}
 if e:=store.Init(s);e!=nil{t.Fatal(e)}
 exe,e:=os.Executable();if e!=nil{t.Fatal(e)}
 cmds:=make([]*exec.Cmd,8)
 for i:=range cmds{c:=exec.Command(exe,"-test.run=^TestReserveProcessHelper$")
  c.Env=append(os.Environ(),"QUOTA_TEST_DIRECTORY="+dir,"QUOTA_TEST_ID=process-"+strconv.Itoa(i))
  if e=c.Start();e!=nil{t.Fatal(e)};cmds[i]=c
 }
 wins:=0
 for _,c:=range cmds{e:=c.Wait();if e==nil{wins++;continue};if ex,ok:=e.(*exec.ExitError);!ok||ex.ExitCode()!=2{t.Fatal(e)}}
 if wins!=1{t.Fatalf("cross-process winners %d",wins)}
 // A fresh object recovers the persisted outstanding reservation. A process
 // exit is not terminal provider evidence and does not release the claim.
 recovered:=Store{Dir:dir};l,e:=recovered.Read();if e!=nil{t.Fatal(e)}
 if l.Active==""||l.Version!=2{t.Fatal("lost reservation")}
 d,e:=recovered.Reserve(2,s.Now.Add(time.Minute),Proposal{AttemptID:"after-crash",Units:p.Units});if e!=nil||d.Feasible||d.Reason!="IN_FLIGHT"{t.Fatalf("%+v %v",d,e)}
 if e=os.WriteFile(filepath.Join(dir,"ledger.json"),[]byte("{broken"),0600);e!=nil{t.Fatal(e)}
 if d,e=recovered.Reserve(2,s.Now,p);e==nil||d.Feasible{t.Fatal("corrupt ledger admitted")}
}
