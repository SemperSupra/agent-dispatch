//go:build linux

package quota

import (
 "sync"
 "testing"
 "time"
)

func observation(s Snapshot, now time.Time) ProviderObservation {
 o:=ProviderObservation{SourceRef:"synthetic-observation/v1",ObservedAt:now,FreeOnly:true,CoverageComplete:true,SharedLedgerKnown:true}
 for _,w:=range s.Windows{o.Windows=append(o.Windows,ObservedWindow{Key:w.Key,Kind:w.Kind,Start:w.Start,End:w.End,Limit:w.Limit,Remaining:w.Remaining,OperationalSpent:w.OperationalSpent})}
 return o
}
func settled(t *testing.T)(Store,Ledger,Proposal){
 t.Helper();s,p:=base();store:=Store{Dir:t.TempDir()}
 if e:=store.Init(s);e!=nil{t.Fatal(e)}
 if d,e:=store.Reserve(1,s.Now,p);e!=nil||!d.Feasible{t.Fatalf("%+v %v",d,e)}
 if e:=store.Complete(2,p.AttemptID,true,s.Now,time.Time{});e!=nil{t.Fatal(e)}
 l,e:=store.Read();if e!=nil{t.Fatal(e)}
 return store,l,p
}
func TestRefreshNoRefundAndNextSlice(t *testing.T){
 store,l,p:=settled(t);now:=l.Snapshot.Now.Add(2*time.Minute)
 o:=observation(l.Snapshot,now);o.Windows[0].Remaining=50;o.Windows[1].Remaining=10000
 if d,e:=store.Refresh(l.Version,now,o);e!=nil||!d.Feasible{t.Fatalf("%+v %v",d,e)}
 l,e:=store.Read();if e!=nil{t.Fatal(e)}
 if l.Snapshot.Windows[0].Remaining!=49||l.Snapshot.Windows[1].Remaining!=9700||l.Snapshot.Windows[0].SliceCharged!=1{t.Fatalf("refund or lost charge %+v",l)}
 // Move into the next reset-aligned slice. Rolling interval has ended.
 now=l.Snapshot.Windows[0].Start.Add(6*time.Hour)
 o=observation(l.Snapshot,now);o.Windows[1].Start=now;o.Windows[1].End=now.Add(time.Hour);o.Windows[1].Remaining=10000
 if d,e:=store.Refresh(l.Version,now,o);e!=nil||!d.Feasible{t.Fatalf("%+v %v",d,e)}
 l,e=store.Read();if e!=nil{t.Fatal(e)}
 w:=l.Snapshot.Windows[0]
 if w.SliceCharged!=0||w.QualificationCharged!=1||w.Remaining!=49||l.Snapshot.Windows[1].QualificationCharged!=0{t.Fatalf("bad slice/rolling reset %+v",l)}
 p.AttemptID="slice-next";p.Units[w.Key]=3
 if d,e:=store.Reserve(l.Version,now,p);e!=nil||!d.Feasible{t.Fatalf("%+v %v",d,e)}
 l,e=store.Read();if e!=nil{t.Fatal(e)}
 if l.Snapshot.Windows[0].SliceCharged!=3||l.Snapshot.Windows[0].QualificationCharged!=4{t.Fatal("incorrect cumulative charge")}
 // An active attempt never disappears on refresh.
 o=observation(l.Snapshot,now.Add(time.Minute))
 if d,e:=store.Refresh(l.Version,now.Add(time.Minute),o);e!=nil||d.Reason!="ACTIVE_RESERVATION"{t.Fatalf("%+v %v",d,e)}
}
func TestRefreshExactDailyResetAndIdempotency(t *testing.T){
 store,l,p:=settled(t);now:=l.Snapshot.Windows[0].End
 o:=observation(l.Snapshot,now)
 for i:=range o.Windows{
  w:=&o.Windows[i];duration:=w.End.Sub(w.Start);w.Start=now;w.End=now.Add(duration);w.Remaining=w.Limit
 }
 if d,e:=store.Refresh(l.Version,now,o);e!=nil||!d.Feasible{t.Fatalf("%+v %v",d,e)}
 l,e:=store.Read();if e!=nil{t.Fatal(e)}
 for _,w:=range l.Snapshot.Windows{if w.QualificationCharged!=0||w.SliceCharged!=0||w.Remaining!=w.Limit{t.Fatal("reset failed")}}
 if d,e:=store.Reserve(l.Version,now,p);e!=nil||d.Reason!="DUPLICATE_ATTEMPT"{t.Fatalf("duplicate across reset %+v %v",d,e)}
}
func TestRefreshFailClosed(t *testing.T){
 tests:=[]struct{name string; change func(*ProviderObservation); reason string}{
  {"paid",func(o *ProviderObservation){o.FreeOnly=false},"UNVERIFIED_ENTITLEMENT_OR_SCOPE"},
  {"unknown scope",func(o *ProviderObservation){o.CoverageComplete=false},"UNVERIFIED_ENTITLEMENT_OR_SCOPE"},
  {"unknown ledger",func(o *ProviderObservation){o.SharedLedgerKnown=false},"UNVERIFIED_ENTITLEMENT_OR_SCOPE"},
  {"missing dimension",func(o *ProviderObservation){o.Windows=o.Windows[:1]},"INCOMPLETE_DIMENSIONS"},
  {"duplicate dimension",func(o *ProviderObservation){o.Windows[1]=o.Windows[0]},"DUPLICATE_OBSERVED_WINDOW"},
  {"wrong limit",func(o *ProviderObservation){o.Windows[0].Limit=51},"WINDOW_IDENTITY_OR_COMMITMENT"},
  {"invalid balance",func(o *ProviderObservation){o.Windows[0].Remaining=51},"INVALID_OBSERVED_WINDOW"},
  {"overlapping rolling",func(o *ProviderObservation){o.Windows[1].Start=o.Windows[1].Start.Add(time.Minute);o.Windows[1].End=o.Windows[1].End.Add(time.Minute)},"UNVERIFIED_OR_OVERLAPPING_RESET"},
  {"unexpected window id",func(o *ProviderObservation){o.Windows[0].Key="other"},"WINDOW_IDENTITY_OR_COMMITMENT"},
  {"inconsistent usage",func(o *ProviderObservation){o.Windows[0].OperationalSpent=1},"INCONSISTENT_USAGE"},
 }
 for _,tc:=range tests{t.Run(tc.name,func(t *testing.T){
  store,l,p:=settled(t);now:=l.Snapshot.Now.Add(2*time.Minute);o:=observation(l.Snapshot,now);tc.change(&o)
  d,e:=store.Refresh(l.Version,now,o);if e!=nil||d.Feasible||d.Reason!=tc.reason{t.Fatalf("%+v %v",d,e)}
  l2,e:=store.Read();if e!=nil{t.Fatal(e)}
  if l2.Snapshot.CoverageComplete||l2.Version!=l.Version+1||l2.Snapshot.Windows[0].QualificationCharged!=1{t.Fatal("negative observation not durably held")}
  p.AttemptID="after-hold"
  if d,e:=store.Reserve(l2.Version,now,p);e!=nil||d.Feasible{t.Fatalf("held observation admitted %+v %v",d,e)}
 })}
}
func TestRefreshFreshnessCooldownAndRace(t *testing.T){
 store,l,p:=settled(t);now:=l.Snapshot.Now.Add(2*time.Minute)
 o:=observation(l.Snapshot,now);o.ObservedAt=l.Snapshot.ObservedAt
 if d,e:=store.Refresh(l.Version,now,o);e!=nil||d.Reason!="STALE_OR_UNKNOWN_OBSERVATION"{t.Fatalf("%+v %v",d,e)}
 o=observation(l.Snapshot,now);o.RetryAfter=now.Add(10*time.Minute)
 var wg sync.WaitGroup;results:=make(chan Decision,12);errs:=make(chan error,12)
 for i:=0;i<12;i++{wg.Add(1);go func(){defer wg.Done();d,e:=store.Refresh(l.Version,now,o);results<-d;errs<-e}()}
 wg.Wait();close(results);close(errs);wins:=0
 for d:=range results{if d.Feasible{wins++}else if d.Reason!="STALE_VERSION"{t.Fatalf("%+v",d)}}
 for e:=range errs{if e!=nil{t.Fatal(e)}}
 if wins!=1{t.Fatalf("refresh wins %d",wins)}
 l,e:=store.Read();if e!=nil{t.Fatal(e)}
 // A fresh positive cannot erase the previously verified cooldown.
 now=now.Add(time.Minute);o=observation(l.Snapshot,now)
 if d,e:=store.Refresh(l.Version,now,o);e!=nil||!d.Feasible{t.Fatalf("%+v %v",d,e)}
 l,e=store.Read();if e!=nil{t.Fatal(e)}
 p.AttemptID="cooldown"
 if d,e:=store.Reserve(l.Version,now,p);e!=nil||d.Reason!="PROVIDER_COOLDOWN"{t.Fatalf("%+v %v",d,e)}
}
