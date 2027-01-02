// Package quota is a pure, offline feasibility witness. It neither schedules
// requests nor reserves a shared ledger. Only trusted, fresh snapshots may feed it.
package quota

import (
 "fmt"
 "time"
)

const maxUnits int64 = 1_000_000_000_000

type Window struct {
 Key string // one verified applicable account/pool/window/dimension
 Kind string // fixed-day or rolling
 Start, End time.Time
 Limit, Remaining int64 // provider-observed allowance and remaining after consumption
 Reserved int64 // outstanding commitments not yet reflected in Remaining
 QualificationCharged int64 // consumed + outstanding qualification units in this window
 SliceCharged int64 // same, restricted to current fixed-day slice; zero for rolling
 OperationalSpent int64 // confirmed operational consumption, excluding reservations
}
type Snapshot struct {
 Now, ObservedAt time.Time
 FreeOnly, CoverageComplete, SharedLedgerKnown, ManualAuthorized bool
 AttemptHistoryKnown bool
 DuplicateAttempt bool
 InFlight int
 LastAttempt, RetryAfter time.Time
 ProviderMinimumGap time.Duration
 Windows []Window
}
type Proposal struct {
 AttemptID string
 Units map[string]int64 // conservative upper bounds in every applicable dimension
}
type Decision struct {
 Feasible bool
 Reason string
}
func hold(reason string) Decision { return Decision{false, reason} }
func within(n int64) bool { return n >= 0 && n <= maxUnits }

// Evaluate applies conservative initial pacing, not a launch authorization.
// A caller MUST still reserve atomically against the same snapshot/version,
// including an idempotency key, before performing any external request.
func Evaluate(s Snapshot, p Proposal) Decision {
 if s.Now.IsZero() || s.ObservedAt.IsZero() || s.ObservedAt.After(s.Now) || s.Now.Sub(s.ObservedAt)>5*time.Minute {
  return hold("STALE_OR_UNKNOWN_SNAPSHOT")
 }
 if !s.FreeOnly || !s.CoverageComplete || !s.SharedLedgerKnown || !s.ManualAuthorized || !s.AttemptHistoryKnown {
  return hold("UNVERIFIED_ENTITLEMENT_OR_SCOPE")
 }
 if p.AttemptID=="" || s.DuplicateAttempt { return hold("MISSING_OR_DUPLICATE_ATTEMPT") }
 if s.InFlight!=0 { return hold("IN_FLIGHT") }
 if s.ProviderMinimumGap<0 || (!s.LastAttempt.IsZero() && s.LastAttempt.After(s.Now)) {
  return hold("INVALID_HISTORY")
 }
 if s.Now.Before(s.RetryAfter) { return hold("PROVIDER_COOLDOWN") }
 gap:=s.ProviderMinimumGap
 if gap<time.Minute { gap=time.Minute }
 if !s.LastAttempt.IsZero() && s.Now.Sub(s.LastAttempt)<gap { return hold("REQUEST_SPACING") }
 if len(s.Windows)==0 || len(s.Windows)!=len(p.Units) { return hold("INCOMPLETE_DIMENSIONS") }
 seen:=map[string]bool{}
 for _,w:=range s.Windows {
  if w.Key=="" || seen[w.Key] { return hold("INVALID_WINDOW_ID") }
  seen[w.Key]=true
  n,ok:=p.Units[w.Key]
  if !ok || !within(n) || n==0 { return hold("UNKNOWN_DEMAND:"+w.Key) }
  if w.Start.IsZero() || w.End.IsZero() || !w.Start.Before(w.End) || s.Now.Before(w.Start) || !s.Now.Before(w.End) {
   return hold("OUTSIDE_VERIFIED_WINDOW:"+w.Key)
  }
  for _,v:=range []int64{w.Limit,w.Remaining,w.Reserved,w.QualificationCharged,w.SliceCharged,w.OperationalSpent} {
   if !within(v) { return hold("INVALID_COUNTER:"+w.Key) }
  }
  consumed:=w.Limit-w.Remaining
  if w.Limit==0 || consumed<0 || w.Reserved>w.Remaining || w.OperationalSpent>consumed ||
     w.QualificationCharged+w.OperationalSpent>consumed+w.Reserved || w.SliceCharged>w.QualificationCharged {
   return hold("INCONSISTENT_LEDGER:"+w.Key)
  }
  // Protected reserve is the unconsumed portion of half the verified allowance.
  reserve:=(w.Limit+1)/2-w.OperationalSpent
  if reserve<0 { reserve=0 }
  if w.Reserved+n+reserve>w.Remaining { return hold("OPERATIONAL_RESERVE:"+w.Key) }
  if w.QualificationCharged+n>w.Limit/5 { return hold("QUALIFICATION_CAP:"+w.Key) }
  switch w.Kind {
  case "fixed-day":
   if w.End.Sub(w.Start)!=24*time.Hour { return hold("UNKNOWN_RESET:"+w.Key) }
   k:=int64(s.Now.Sub(w.Start)/(6*time.Hour))
   prior:=w.Limit*k/20
   cumulative:=w.Limit*(k+1)/20
   // No catch-up bursts: unused earlier slice capacity cannot be spent now.
   if w.SliceCharged+n>cumulative-prior || w.QualificationCharged+n>cumulative {
    return hold("SLICE_CAP:"+w.Key)
   }
  case "rolling":
   if w.SliceCharged!=0 { return hold("INVALID_ROLLING_SLICE:"+w.Key) }
  default:
   return hold("UNKNOWN_WINDOW_KIND:"+w.Key)
  }
 }
 return Decision{true,fmt.Sprintf("FEASIBLE_%d_DIMENSIONS_RESERVATION_STILL_REQUIRED",len(seen))}
}
