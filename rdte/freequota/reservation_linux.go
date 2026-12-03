//go:build linux

package quota

// Disposable single-domain filesystem witness. All writers must cooperate
// through the same trusted directory on one local filesystem. This is not a
// provider adapter, distributed ledger, scheduler, or dispatch authority.

import (
 "encoding/json"
 "errors"
 "fmt"
 "os"
 "path/filepath"
 "syscall"
 "time"
)

type Attempt struct {
 Units map[string]int64
 State string
}
type Ledger struct {
 Version uint64
 Snapshot Snapshot
 Attempts map[string]Attempt
 Active string
}
type Store struct { Dir string }

func (s Store) locked(fn func() error) error {
 f,err:=os.OpenFile(filepath.Join(s.Dir,"ledger.lock"),os.O_CREATE|os.O_RDWR,0600)
 if err!=nil{return err}
 defer f.Close()
 if err=syscall.Flock(int(f.Fd()),syscall.LOCK_EX);err!=nil{return err}
 defer syscall.Flock(int(f.Fd()),syscall.LOCK_UN)
 return fn()
}
func (s Store) read() (Ledger,error) {
 var l Ledger
 b,err:=os.ReadFile(filepath.Join(s.Dir,"ledger.json"));if err!=nil{return l,err}
 if err=json.Unmarshal(b,&l);err!=nil{return l,err}
 if l.Version==0||l.Attempts==nil{return l,errors.New("invalid ledger")}
 if (l.Active=="")!=(l.Snapshot.InFlight==0)||l.Snapshot.InFlight<0||l.Snapshot.InFlight>1{return l,errors.New("inconsistent active attempt")}
 if l.Active!=""{a,ok:=l.Attempts[l.Active];if !ok||a.State!="reserved"{return l,errors.New("inconsistent attempt")}}
 return l,nil
}
func (s Store) write(l Ledger) error {
 b,err:=json.Marshal(l);if err!=nil{return err}
 f,err:=os.CreateTemp(s.Dir,".ledger-");if err!=nil{return err}
 name:=f.Name();defer os.Remove(name)
 if _,err=f.Write(b);err!=nil{f.Close();return err}
 if err=f.Sync();err!=nil{f.Close();return err}
 if err=f.Close();err!=nil{return err}
 if err=os.Rename(name,filepath.Join(s.Dir,"ledger.json"));err!=nil{return err}
 d,err:=os.Open(s.Dir);if err!=nil{return err};defer d.Close()
 return d.Sync()
}

// Init accepts a trusted synthetic snapshot once. No refresh, quota rollover,
// or migration is implemented. A production caller must establish provenance.
func (s Store) Init(snapshot Snapshot) error {
 return s.locked(func()error{
  if _,err:=os.Stat(filepath.Join(s.Dir,"ledger.json"));err==nil{return errors.New("already initialized")}else if !os.IsNotExist(err){return err}
  if snapshot.InFlight!=0||snapshot.DuplicateAttempt{return errors.New("unreconciled initial state")}
  for _,w:=range snapshot.Windows{if w.Reserved!=0{return errors.New("unreconciled commitments")}}
  return s.write(Ledger{Version:1,Snapshot:snapshot,Attempts:map[string]Attempt{}})
 })
}
func (s Store) Read() (Ledger,error) {
 var l Ledger
 err:=s.locked(func()error{var err error;l,err=s.read();return err})
 return l,err
}

// Reserve combines version check, policy evaluation, and persisted reservation
// under one interprocess lock. Replaying a prior ID never grants another launch.
// Errors after a write may be ambiguous: caller must reread; never dispatch.
func (s Store) Reserve(expected uint64,now time.Time,p Proposal)(Decision,error){
 result:=hold("IO_OR_UNCERTAIN")
 err:=s.locked(func()error{
  l,err:=s.read();if err!=nil{return err}
  if _,ok:=l.Attempts[p.AttemptID];ok{result=hold("DUPLICATE_ATTEMPT");return nil}
  if l.Version!=expected{result=hold("STALE_VERSION");return nil}
  if now.Before(l.Snapshot.Now){result=hold("CLOCK_REGRESSION");return nil}
  l.Snapshot.Now=now
  d:=Evaluate(l.Snapshot,p);if !d.Feasible{result=d;return nil}
  if l.Version==^uint64(0){return errors.New("version exhausted")}
  for i:=range l.Snapshot.Windows{
   w:=&l.Snapshot.Windows[i];n:=p.Units[w.Key]
   w.Reserved+=n;w.QualificationCharged+=n
   if w.Kind=="fixed-day"{w.SliceCharged+=n}
  }
  units:=map[string]int64{};for k,n:=range p.Units{units[k]=n}
  l.Attempts[p.AttemptID]=Attempt{Units:units,State:"reserved"}
  l.Active=p.AttemptID;l.Snapshot.InFlight=1;l.Snapshot.LastAttempt=now;l.Version++
  if err=s.write(l);err!=nil{return err}
  result=Decision{true,"RESERVED_SYNTHETIC_WITNESS_ONLY"};return nil
 })
 return result,err
}

// Complete accepts trusted terminal evidence only. Charge the FULL forecast
// even if actual usage is unavailable or lower; no refund or expiry-by-clock.
// If terminal state is unknown, the in-flight reservation persists.
func(s Store) Complete(expected uint64,id string,terminal bool,now time.Time,retryAfter time.Time)error{
 return s.locked(func()error{
  l,err:=s.read();if err!=nil{return err}
  if l.Version!=expected||l.Active!=id||id==""||!terminal{return errors.New("unverified or stale completion")}
  if now.Before(l.Snapshot.Now)||l.Version==^uint64(0){return errors.New("invalid completion clock/version")}
  a:=l.Attempts[id]
  for i:=range l.Snapshot.Windows{
   w:=&l.Snapshot.Windows[i];n:=a.Units[w.Key]
   if n<=0||n>w.Reserved||n>w.Remaining{return fmt.Errorf("inconsistent settlement %s",w.Key)}
   w.Reserved-=n;w.Remaining-=n
  }
  // Slice counters are not rolled forward automatically. Refresh/reset is
  // a separate prerequisite; conservatively retain counters across slices.
  a.State="terminal-full-charge";l.Attempts[id]=a;l.Active="";l.Snapshot.InFlight=0;l.Snapshot.Now=now
  if retryAfter.After(l.Snapshot.RetryAfter){l.Snapshot.RetryAfter=retryAfter}
  l.Version++
  return s.write(l)
 })
}
