//go:build linux

// OpenRouter GET /api/v1/key free daily account counter is a read-only sensor,
// not an authenticated source, shared ledger, or execution admission.
package quota

import (
 "bytes"
 "encoding/json"
 "errors"
 "io"
 "time"
)
type OpenRouterDailySignal struct {
 Schema, Source string
 ObservedUTC, WindowStartUTC, WindowEndUTC time.Time
 Used, Limit, Remaining int64
 SharedLedgerKnown, AuthenticatedProviderSource bool
 WireRequestBoundKnown, MayAuthorizeInference bool
 ReservationState string
}
func ParseOpenRouterDailyKey(raw []byte, started, observed time.Time) (OpenRouterDailySignal,error) {
 hold:=func(reason string)(OpenRouterDailySignal,error){return OpenRouterDailySignal{},errors.New(reason)}
 if len(raw)==0||len(raw)>16384{return hold("OPENROUTER_BODY_ABSENT_OR_OVERSIZED")}
 if started.IsZero()||observed.IsZero()||started.After(observed)||observed.Sub(started)>time.Minute{
  return hold("OPENROUTER_OBSERVATION_CLOCK_UNTRUSTED")
 }
 started=started.UTC();observed=observed.UTC()
 y0,m0,d0:=started.Date();y1,m1,d1:=observed.Date()
 if y0!=y1||m0!=m1||d0!=d1{return hold("OPENROUTER_UTC_DAY_ROLLOVER")}
 decoder:=json.NewDecoder(bytes.NewReader(raw));decoder.UseNumber()
 var root map[string]interface{}
 if err:=decoder.Decode(&root);err!=nil{return hold("OPENROUTER_JSON_INVALID")}
 var extra interface{}
 if err:=decoder.Decode(&extra);err!=io.EOF{return hold("OPENROUTER_TRAILING_DATA")}
 data,ok:=root["data"].(map[string]interface{});if !ok{return hold("OPENROUTER_KEY_DATA_MISSING")}
 if data["is_management_key"]!=false||data["is_provisioning_key"]!=false{
  return hold("OPENROUTER_INFERENCE_KEY_NOT_PROVEN")
 }
 counters,ok:=data["free_model_daily_requests"].(map[string]interface{})
 if !ok{return hold("OPENROUTER_COUNTER_UNOBSERVED")}
 parse:=func(name string)(int64,bool){
  v,ok:=counters[name].(json.Number);if !ok{return 0,false}
  n,err:=v.Int64();return n,err==nil&&within(n)
 }
 used,u:=parse("used");limit,l:=parse("limit");remaining,r:=parse("remaining")
 // Provider documentation demonstrates used above limit (1004/1000).
 // The provider-reported remaining is floored at zero in that exhausted case;
 // no positive headroom or lease may be inferred from this sensor.
 if !u||!l||!r||limit==0||remaining>limit||(
  (used<limit && remaining!=limit-used)||(used>=limit && remaining!=0)){
  return hold("OPENROUTER_COUNTER_INCONSISTENT")
 }
 start:=time.Date(y1,m1,d1,0,0,0,0,time.UTC)
 return OpenRouterDailySignal{
  Schema:"openrouter-free-daily-sensor-v1",
  Source:"GET /api/v1/key free_model_daily_requests",
  ObservedUTC:observed,WindowStartUTC:start,WindowEndUTC:start.Add(24*time.Hour),
  Used:used,Limit:limit,Remaining:remaining,
  ReservationState:"NOT_RESERVED",
  SharedLedgerKnown:false,AuthenticatedProviderSource:false,
  WireRequestBoundKnown:false,MayAuthorizeInference:false,
 },nil
}
// A shadow snapshot intentionally cannot pass Evaluate. The operational /
// qualification consumption split, effective auth and shared lease are UNKNOWN.
func (s OpenRouterDailySignal) ShadowSnapshot() Snapshot {
 return Snapshot{
  Now:s.ObservedUTC,ObservedAt:s.ObservedUTC,
  FreeOnly:false,CoverageComplete:false,SharedLedgerKnown:false,
  ManualAuthorized:false,AttemptHistoryKnown:false,
  Windows:[]Window{{
   Key:"openrouter-account-free-daily-unverified",
   Kind:"fixed-day",Start:s.WindowStartUTC,End:s.WindowEndUTC,
   Limit:s.Limit,Remaining:s.Remaining,
  }},
 }
}
