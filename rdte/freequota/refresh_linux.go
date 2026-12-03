//go:build linux

package quota

// ProviderObservation is a normalized input from an EXTERNAL trusted provider
// and shared-ledger authority. This witness cannot authenticate it. Its caller
// must establish provenance and account/domain coverage; no network calls here.
import (
 "errors"
 "time"
)

type ObservedWindow struct {
 Key, Kind string
 Start, End time.Time
 Limit, Remaining, OperationalSpent int64
}
type ProviderObservation struct {
 SourceRef string
 ObservedAt time.Time
 FreeOnly, CoverageComplete, SharedLedgerKnown bool
 RetryAfter time.Time
 Windows []ObservedWindow
}

func validObserved(w ObservedWindow, now, observed time.Time) bool {
 if w.Key=="" || w.Start.IsZero() || w.End.IsZero() || !w.Start.Before(w.End) ||
    now.Before(w.Start) || !now.Before(w.End) || observed.Before(w.Start) || !observed.Before(w.End) ||
    !within(w.Limit) || w.Limit==0 || !within(w.Remaining) || w.Remaining>w.Limit ||
    !within(w.OperationalSpent) || w.OperationalSpent>w.Limit-w.Remaining { return false }
 switch w.Kind {
 case "fixed-day": return w.End.Sub(w.Start)==24*time.Hour
 case "rolling": return true
 default: return false
 }
}

// Refresh never releases an active reservation. A fresh authoritative negative
// or incompatible observation is durably held, rather than silently retaining
// a still-fresh old positive. Within a window, conservative full charges cannot
// be refunded by an observed increase. Overlapping rolling windows HOLD.
func(s Store) Refresh(expected uint64, now time.Time, o ProviderObservation)(Decision,error){
 result:=hold("IO_OR_UNCERTAIN")
 err:=s.locked(func()error{
  l,err:=s.read();if err!=nil{return err}
  if l.Version!=expected {result=hold("STALE_VERSION");return nil}
  if l.Version==^uint64(0){return errors.New("version exhausted")}
  if o.SourceRef=="" || now.IsZero() || now.Before(l.Snapshot.Now) ||
     o.ObservedAt.IsZero() || !o.ObservedAt.After(l.Snapshot.ObservedAt) ||
     o.ObservedAt.After(now) || now.Sub(o.ObservedAt)>5*time.Minute {
   result=hold("STALE_OR_UNKNOWN_OBSERVATION");return nil
  }
  next:=l.Snapshot
  next.Now=now;next.ObservedAt=o.ObservedAt
  next.FreeOnly=o.FreeOnly;next.CoverageComplete=o.CoverageComplete;next.SharedLedgerKnown=o.SharedLedgerKnown
  if o.RetryAfter.After(next.RetryAfter){next.RetryAfter=o.RetryAfter}
  persistHold:=func(reason string)error{
   // Preserve the old windows and charges, but prevent further inference.
   next.CoverageComplete=false
   l.Snapshot=next;l.Version++
   if err:=s.write(l);err!=nil{return err}
   result=hold(reason);return nil
  }
  // A fresh observation during active work cannot safely reconcile consumption.
  // Persist HOLD while keeping the reservation and every charge intact. This
  // also retains a newly observed cooldown or lost free entitlement.
  if l.Active!="" || l.Snapshot.InFlight!=0 {return persistHold("ACTIVE_RESERVATION")}
  if !o.FreeOnly || !o.CoverageComplete || !o.SharedLedgerKnown {
   return persistHold("UNVERIFIED_ENTITLEMENT_OR_SCOPE")
  }
  if len(o.Windows)!=len(next.Windows)||len(o.Windows)==0{return persistHold("INCOMPLETE_DIMENSIONS")}
  observed:=map[string]ObservedWindow{}
  for _,w:=range o.Windows{
   if !validObserved(w,now,o.ObservedAt){return persistHold("INVALID_OBSERVED_WINDOW")}
   if _,ok:=observed[w.Key];ok{return persistHold("DUPLICATE_OBSERVED_WINDOW")}
   observed[w.Key]=w
  }
  rebuilt:=make([]Window,0,len(next.Windows))
  for _,old:=range next.Windows{
   w,ok:=observed[old.Key]
   if !ok||w.Kind!=old.Kind||w.Limit!=old.Limit||old.Reserved!=0{return persistHold("WINDOW_IDENTITY_OR_COMMITMENT")}
   n:=old
   if w.Start.Equal(old.Start)&&w.End.Equal(old.End){
    if w.Remaining<n.Remaining{n.Remaining=w.Remaining}
    if w.OperationalSpent<n.OperationalSpent{return persistHold("OPERATIONAL_HISTORY_REGRESSION")}
    n.OperationalSpent=w.OperationalSpent
    if n.Kind=="fixed-day" && !next.LastAttempt.IsZero() && !next.LastAttempt.Before(n.Start) &&
       now.Sub(n.Start)/(6*time.Hour)>next.LastAttempt.Sub(n.Start)/(6*time.Hour) {
     n.SliceCharged=0
    }
    if n.QualificationCharged+n.OperationalSpent>n.Limit-n.Remaining{return persistHold("INCONSISTENT_USAGE")}
   }else{
    // Do not infer reset from local midnight or an overlapping rolling interval.
    if now.Before(old.End)||w.Start.Before(old.End)||
       (old.Kind=="fixed-day"&&!w.Start.Equal(old.End)){
     return persistHold("UNVERIFIED_OR_OVERLAPPING_RESET")
    }
    // LastAttempt is the start time, not the terminal time. A completed
    // call spanning the reset may have consumed the new window. Without an
    // event-history-aware provider projection, resetting charges is unsafe.
    if !l.Snapshot.Now.Before(old.End){return persistHold("CROSS_WINDOW_ACCOUNTING_UNKNOWN")}
    if !next.LastAttempt.IsZero()&&!next.LastAttempt.Before(w.Start){
     return persistHold("ATTEMPT_IN_NEW_WINDOW")
    }
    n=Window{Key:w.Key,Kind:w.Kind,Start:w.Start,End:w.End,Limit:w.Limit,
      Remaining:w.Remaining,OperationalSpent:w.OperationalSpent}
   }
   rebuilt=append(rebuilt,n)
  }
  next.Windows=rebuilt
  l.Snapshot=next;l.Version++
  if err:=s.write(l);err!=nil{return err}
  result=Decision{true,"REFRESHED_SYNTHETIC_WITNESS_ONLY"};return nil
 })
 return result,err
}
