//go:build linux

package quota

import (
 "testing"
 "time"
)

// A fresh negative while active must survive settlement; a return code alone
// cannot revoke previously persisted admission.
func TestActiveRefreshRevocationSurvivesCompletion(t *testing.T){
 for _,kind:=range []string{"paid","throttle","scope"}{
  t.Run(kind,func(t *testing.T){
   s,p:=base();store:=Store{Dir:t.TempDir()}
   if e:=store.Init(s);e!=nil{t.Fatal(e)}
   if d,e:=store.Reserve(1,s.Now,p);e!=nil||!d.Feasible{t.Fatalf("%+v %v",d,e)}
   l,e:=store.Read();if e!=nil{t.Fatal(e)}
   now:=s.Now.Add(time.Second);o:=observation(l.Snapshot,now)
   switch kind{case "paid":o.FreeOnly=false;case "scope":o.CoverageComplete=false;case "throttle":o.RetryAfter=now.Add(10*time.Minute)}
   if d,e:=store.Refresh(l.Version,now,o);e!=nil||d.Feasible||d.Reason!="ACTIVE_RESERVATION"{t.Fatalf("%+v %v",d,e)}
   l,e=store.Read();if e!=nil{t.Fatal(e)}
   if l.Active!=p.AttemptID||l.Snapshot.InFlight!=1||l.Snapshot.CoverageComplete||l.Snapshot.Windows[0].Reserved!=1||l.Snapshot.Windows[1].Reserved!=300{t.Fatalf("reservation lost or revocation unpersisted: %+v",l)}
   if kind=="throttle"&&!l.Snapshot.RetryAfter.Equal(o.RetryAfter){t.Fatal("cooldown lost")}
   if e=store.Complete(l.Version,p.AttemptID,true,now,time.Time{});e!=nil{t.Fatal(e)}
   l,e=store.Read();if e!=nil{t.Fatal(e)}
   if l.Snapshot.CoverageComplete||l.Snapshot.Windows[0].QualificationCharged!=1||l.Snapshot.Windows[0].Remaining!=49{t.Fatal("settlement erased hold or charge")}
   p.AttemptID="after-revocation"
   if d,e:=store.Reserve(l.Version,now.Add(time.Minute),p);e!=nil||d.Feasible{t.Fatalf("revoked snapshot admitted: %+v %v",d,e)}
  })
 }
}

func TestResetCrossingTerminalAccountingHolds(t *testing.T){
 s,p:=base()
 // Put the attempt immediately before a verified daily reset. Keep only the
 // daily window to isolate the reset boundary.
 s.Windows=s.Windows[:1];w:=&s.Windows[0]
 s.Now=w.End.Add(-time.Second);s.ObservedAt=s.Now
 p.Units=map[string]int64{w.Key:1}
 store:=Store{Dir:t.TempDir()}
 if e:=store.Init(s);e!=nil{t.Fatal(e)}
 if d,e:=store.Reserve(1,s.Now,p);e!=nil||!d.Feasible{t.Fatalf("%+v %v",d,e)}
 terminal:=w.End.Add(time.Second)
 if e:=store.Complete(2,p.AttemptID,true,terminal,time.Time{});e!=nil{t.Fatal(e)}
 l,e:=store.Read();if e!=nil{t.Fatal(e)}
 now:=terminal.Add(time.Second);o:=observation(l.Snapshot,now)
 o.Windows[0].Start=w.End;o.Windows[0].End=w.End.Add(24*time.Hour);o.Windows[0].Remaining=w.Limit
 if d,e:=store.Refresh(l.Version,now,o);e!=nil||d.Feasible||d.Reason!="CROSS_WINDOW_ACCOUNTING_UNKNOWN"{t.Fatalf("%+v %v",d,e)}
 l,e=store.Read();if e!=nil{t.Fatal(e)}
 if l.Snapshot.CoverageComplete||l.Snapshot.Windows[0].QualificationCharged!=1||!l.Snapshot.Windows[0].Start.Equal(w.Start){t.Fatal("ambiguous reset released capacity")}
}
func TestRegressedOperationalHistoryRevokes(t *testing.T){
 s,p:=base();s.Windows[0].OperationalSpent=3;s.Windows[0].Remaining=47
 store:=Store{Dir:t.TempDir()}
 if e:=store.Init(s);e!=nil{t.Fatal(e)}
 if d,e:=store.Reserve(1,s.Now,p);e!=nil||!d.Feasible{t.Fatalf("%+v %v",d,e)}
 if e:=store.Complete(2,p.AttemptID,true,s.Now,time.Time{});e!=nil{t.Fatal(e)}
 l,e:=store.Read();if e!=nil{t.Fatal(e)}
 now:=s.Now.Add(time.Minute);o:=observation(l.Snapshot,now);o.Windows[0].OperationalSpent=2
 if d,e:=store.Refresh(l.Version,now,o);e!=nil||d.Feasible||d.Reason!="OPERATIONAL_HISTORY_REGRESSION"{t.Fatalf("%+v %v",d,e)}
 l,e=store.Read();if e!=nil{t.Fatal(e)}
 if l.Snapshot.CoverageComplete||l.Snapshot.Windows[0].OperationalSpent!=3{t.Fatal("regression not held")}
}
