package quota

import (
 "testing"
 "time"
)

func base() (Snapshot, Proposal) {
 start:=time.Date(2026,1,1,3,0,0,0,time.UTC)
 now:=start.Add(time.Hour)
 s:=Snapshot{Now:now,ObservedAt:now,FreeOnly:true,CoverageComplete:true,
  SharedLedgerKnown:true,ManualAuthorized:true,AttemptHistoryKnown:true,
  Windows:[]Window{{Key:"shared-requests/day",Kind:"fixed-day",Start:start,End:start.Add(24*time.Hour),Limit:50,Remaining:50},
   {Key:"shared-tokens/hour",Kind:"rolling",Start:now.Add(-time.Minute),End:now.Add(59*time.Minute),Limit:10000,Remaining:10000}}}
 return s,Proposal{AttemptID:"synthetic-a",Units:map[string]int64{"shared-requests/day":1,"shared-tokens/hour":300}}
}
func TestPacing(t *testing.T) {
 tests:=[]struct{name string; change func(*Snapshot,*Proposal); reason string}{
  {"fresh",func(s *Snapshot,p *Proposal){},""},
  {"unknown free",func(s *Snapshot,p *Proposal){s.FreeOnly=false},"UNVERIFIED_ENTITLEMENT_OR_SCOPE"},
  {"unknown overlap",func(s *Snapshot,p *Proposal){s.CoverageComplete=false},"UNVERIFIED_ENTITLEMENT_OR_SCOPE"},
  {"unknown ledger",func(s *Snapshot,p *Proposal){s.SharedLedgerKnown=false},"UNVERIFIED_ENTITLEMENT_OR_SCOPE"},
  {"manual gate",func(s *Snapshot,p *Proposal){s.ManualAuthorized=false},"UNVERIFIED_ENTITLEMENT_OR_SCOPE"},
  {"unknown history",func(s *Snapshot,p *Proposal){s.AttemptHistoryKnown=false},"UNVERIFIED_ENTITLEMENT_OR_SCOPE"},
  {"stale",func(s *Snapshot,p *Proposal){s.ObservedAt=s.Now.Add(-6*time.Minute)},"STALE_OR_UNKNOWN_SNAPSHOT"},
  {"future observation",func(s *Snapshot,p *Proposal){s.ObservedAt=s.Now.Add(time.Second)},"STALE_OR_UNKNOWN_SNAPSHOT"},
  {"duplicate",func(s *Snapshot,p *Proposal){s.DuplicateAttempt=true},"MISSING_OR_DUPLICATE_ATTEMPT"},
  {"missing id",func(s *Snapshot,p *Proposal){p.AttemptID=""},"MISSING_OR_DUPLICATE_ATTEMPT"},
  {"in flight",func(s *Snapshot,p *Proposal){s.InFlight=1},"IN_FLIGHT"},
  {"429 cooldown",func(s *Snapshot,p *Proposal){s.RetryAfter=s.Now.Add(time.Hour)},"PROVIDER_COOLDOWN"},
  {"spacing",func(s *Snapshot,p *Proposal){s.LastAttempt=s.Now.Add(-59*time.Second)},"REQUEST_SPACING"},
  {"provider stricter",func(s *Snapshot,p *Proposal){s.LastAttempt=s.Now.Add(-90*time.Second);s.ProviderMinimumGap=2*time.Minute},"REQUEST_SPACING"},
  {"spacing equality",func(s *Snapshot,p *Proposal){s.LastAttempt=s.Now.Add(-time.Minute)},""},
  {"missing tokens",func(s *Snapshot,p *Proposal){delete(p.Units,"shared-tokens/hour")},"INCOMPLETE_DIMENSIONS"},
  {"unknown demand",func(s *Snapshot,p *Proposal){p.Units["shared-tokens/hour"]=0},"UNKNOWN_DEMAND:shared-tokens/hour"},
  {"token limit independent",func(s *Snapshot,p *Proposal){p.Units["shared-tokens/hour"]=2001},"QUALIFICATION_CAP:shared-tokens/hour"},
  {"first slice burst",func(s *Snapshot,p *Proposal){p.Units["shared-requests/day"]=3},"SLICE_CAP:shared-requests/day"},
  {"reserved quota",func(s *Snapshot,p *Proposal){s.Windows[0].Reserved=25},"OPERATIONAL_RESERVE:shared-requests/day"},
  {"spent slice",func(s *Snapshot,p *Proposal){s.Windows[0].QualificationCharged=2;s.Windows[0].SliceCharged=2;s.Windows[0].Remaining=48},"SLICE_CAP:shared-requests/day"},
  {"bad counters",func(s *Snapshot,p *Proposal){s.Windows[0].Remaining=51},"INCONSISTENT_LEDGER:shared-requests/day"},
  {"unknown reset",func(s *Snapshot,p *Proposal){s.Windows[0].End=s.Windows[0].Start.Add(25*time.Hour)},"UNKNOWN_RESET:shared-requests/day"},
  {"expired window",func(s *Snapshot,p *Proposal){s.Windows[0].End=s.Now},"OUTSIDE_VERIFIED_WINDOW:shared-requests/day"},
  {"unspent old slice cannot burst",func(s *Snapshot,p *Proposal){s.Now=s.Windows[0].Start.Add(6*time.Hour);s.ObservedAt=s.Now;s.Windows[1].Start=s.Now;s.Windows[1].End=s.Now.Add(time.Hour);p.Units["shared-requests/day"]=4},"SLICE_CAP:shared-requests/day"},
  {"second slice permits three",func(s *Snapshot,p *Proposal){s.Now=s.Windows[0].Start.Add(6*time.Hour);s.ObservedAt=s.Now;s.Windows[1].Start=s.Now;s.Windows[1].End=s.Now.Add(time.Hour);p.Units["shared-requests/day"]=3},""},
  {"operational already consumed",func(s *Snapshot,p *Proposal){s.Windows[0].Remaining=25;s.Windows[0].OperationalSpent=25},""},
  {"oversized integer",func(s *Snapshot,p *Proposal){p.Units["shared-tokens/hour"]=maxUnits+1},"UNKNOWN_DEMAND:shared-tokens/hour"},
 }
 for _,tc:=range tests { t.Run(tc.name,func(t *testing.T){s,p:=base();tc.change(&s,&p);got:=Evaluate(s,p);if tc.reason=="" {if !got.Feasible {t.Fatalf("expected feasible: %+v",got)}} else if got.Feasible||got.Reason!=tc.reason {t.Fatalf("want %s, got %+v",tc.reason,got)}}) }
}

func TestAllSliceBudgets(t *testing.T) {
 // Exhaustively check 1..1000 daily allowances. No slice may exceed its
 // integer increment, and all four increments sum to floor(20% of L).
 for l:=int64(1);l<=1000;l++ {
  sum:=int64(0)
  for k:=int64(0);k<4;k++ {
   cap:=l*(k+1)/20-l*k/20;sum+=cap
   s,p:=base();s.Windows=s.Windows[:1];w:=&s.Windows[0]
   w.Limit=l;w.Remaining=l;s.Now=w.Start.Add(time.Duration(k)*6*time.Hour);s.ObservedAt=s.Now
   if cap>0 {p.Units=map[string]int64{w.Key:cap};if d:=Evaluate(s,p);!d.Feasible {t.Fatalf("L=%d slice=%d cap=%d %+v",l,k,cap,d)}}
   p.Units=map[string]int64{w.Key:cap+1};if d:=Evaluate(s,p);d.Feasible {t.Fatalf("burst admitted L=%d slice=%d",l,k)}
  }
  if sum!=l/5 {t.Fatalf("rounding leak L=%d",l)}
 }
}
