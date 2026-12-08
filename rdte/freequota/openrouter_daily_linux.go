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
// rejectAmbiguousOpenRouterJSON rejects duplicate object members at ANY depth.
// encoding/json otherwise keeps the final duplicate value, which is not an
// acceptable observation of a provider's credential-scope or free-quota state.
func rejectAmbiguousOpenRouterJSON(raw []byte) error {
 d:=json.NewDecoder(bytes.NewReader(raw));d.UseNumber()
 var visit func(int) error
 visit=func(depth int) error {
  if depth>32{return errors.New("OPENROUTER_JSON_DEPTH_EXCEEDED")}
  token,err:=d.Token();if err!=nil{return err}
  delim,ok:=token.(json.Delim);if !ok{return nil}
  switch delim {
  case '{':
   seen:=map[string]bool{}
   for d.More(){
    item,err:=d.Token();if err!=nil{return err}
    key,ok:=item.(string);if !ok{return errors.New("OPENROUTER_JSON_OBJECT_KEY_INVALID")}
    if seen[key]{return errors.New("OPENROUTER_JSON_DUPLICATE_KEY")}
    seen[key]=true
    if err:=visit(depth+1);err!=nil{return err}
   }
   end,err:=d.Token();if err!=nil{return err}
   if end!=json.Delim('}') {return errors.New("OPENROUTER_JSON_OBJECT_NOT_CLOSED")}
  case '[':
   for d.More(){if err:=visit(depth+1);err!=nil{return err}}
   end,err:=d.Token();if err!=nil{return err}
   if end!=json.Delim(']') {return errors.New("OPENROUTER_JSON_ARRAY_NOT_CLOSED")}
  default:
   return errors.New("OPENROUTER_JSON_UNEXPECTED_DELIMITER")
  }
  return nil
 }
 if err:=visit(0);err!=nil{return err}
 if _,err:=d.Token();err!=io.EOF{return errors.New("OPENROUTER_JSON_TRAILING_CONTENT")}
 return nil
}

func ParseOpenRouterDailyKey(raw []byte, started, observed time.Time) (OpenRouterDailySignal,error) {
 hold:=func(reason string)(OpenRouterDailySignal,error){return OpenRouterDailySignal{},errors.New(reason)}
 if len(raw)==0||len(raw)>16384{return hold("OPENROUTER_BODY_ABSENT_OR_OVERSIZED")}
 if err:=rejectAmbiguousOpenRouterJSON(raw);err!=nil{return hold("OPENROUTER_JSON_AMBIGUOUS_OR_INVALID")}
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
