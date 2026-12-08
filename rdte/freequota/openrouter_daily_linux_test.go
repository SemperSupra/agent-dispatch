//go:build linux
package quota

import (
 "fmt"
 "strings"
 "testing"
 "time"
)
func r4eSample(used,limit,remaining string) []byte {
 return []byte(fmt.Sprintf("{\"data\":{\"is_management_key\":false,\"is_provisioning_key\":false,\"label\":\"PRIVATE_LABEL\",\"key\":\"sk-or-v1-DO_NOT_LEAK\",\"usage\":82,\"free_model_daily_requests\":{\"used\":%s,\"limit\":%s,\"remaining\":%s}}}",used,limit,remaining))
}
func r4eTimes() (time.Time,time.Time) {
 start:=time.Date(2026,12,6,9,15,0,0,time.UTC)
 return start,start.Add(2*time.Second)
}
func TestOpenRouterNativeReadOnlySensor(t *testing.T) {
 a,b:=r4eTimes()
 s,err:=ParseOpenRouterDailyKey(r4eSample("12","50","38"),a,b)
 if err!=nil{t.Fatal(err)}
 if s.Used!=12||s.Limit!=50||s.Remaining!=38 {t.Fatalf("bad counters %+v",s)}
 if s.WindowStartUTC.Format(time.RFC3339)!="2026-12-06T00:00:00Z"||s.WindowEndUTC.Format(time.RFC3339)!="2026-12-07T00:00:00Z"{t.Fatal("UTC bounds wrong")}
 if s.MayAuthorizeInference||s.SharedLedgerKnown||s.AuthenticatedProviderSource||s.WireRequestBoundKnown||s.ReservationState!="NOT_RESERVED"{t.Fatal("sensor granted authority")}
 rendered:=fmt.Sprintf("%+v",s)
 for _,secret:=range []string{"PRIVATE_LABEL","sk-or-v1","usage"}{
  if strings.Contains(rendered,secret){t.Fatalf("secret escaped: %s",secret)}
 }
 shadow:=s.ShadowSnapshot()
 check:=Evaluate(shadow,Proposal{AttemptID:"one",Units:map[string]int64{"openrouter-account-free-daily-unverified":1}})
 if check.Feasible||check.Reason!="UNVERIFIED_ENTITLEMENT_OR_SCOPE"{t.Fatalf("self-granted %v",check)}
}
func TestOpenRouterNativeCreditTiersPreserved(t *testing.T) {
 a,b:=r4eTimes()
 for _,tc:=range []struct{used,limit,remaining string;want int64}{
  {"0","50","50",50},{"5","1000","995",1000},{"50","50","0",50},
 }{
  s,err:=ParseOpenRouterDailyKey(r4eSample(tc.used,tc.limit,tc.remaining),a,b)
  if err!=nil||s.Limit!=tc.want||s.MayAuthorizeInference{t.Fatalf("tier %+v error %v",tc,err)}
 }
}
func TestOpenRouterNativeValidExhaustedOverrunDoesNotAuthorize(t *testing.T) {
 a,b:=r4eTimes()
 v,err:=ParseOpenRouterDailyKey(r4eSample("1004","1000","0"),a,b)
 if err!=nil{t.Fatal(err)}
 if v.Used!=1004||v.Limit!=1000||v.Remaining!=0||v.MayAuthorizeInference{
  t.Fatalf("exhausted overrun misclassified: %+v",v)
 }
 for _,remaining:=range []string{"1","1000"}{
  if _,err:=ParseOpenRouterDailyKey(r4eSample("1004","1000",remaining),a,b);err==nil{
   t.Fatalf("contradictory provider overrun remaining=%s",remaining)
  }
 }
}
func TestOpenRouterNativeInvalidCountsHold(t *testing.T) {
 a,b:=r4eTimes()
 samples:=[][]byte{
  nil,[]byte(""),[]byte("{}"),[]byte("{\"data\":{}}"),
  []byte("{\"data\":{\"is_management_key\":true,\"free_model_daily_requests\":{\"used\":0,\"limit\":50,\"remaining\":50}}}"),
  []byte("{\"data\":{\"is_management_key\":false,\"free_model_daily_requests\":{\"used\":0,\"limit\":50,\"remaining\":50}}}"),
  []byte("{\"data\":{\"is_management_key\":false,\"is_provisioning_key\":true,\"free_model_daily_requests\":{\"used\":0,\"limit\":50,\"remaining\":50}}}"),
  r4eSample("0.0","50","50"),r4eSample("0","50.0","50"),
  r4eSample("0","5e1","50"),r4eSample("true","50","49"),
  r4eSample("-1","50","51"),r4eSample("0","0","0"),
  r4eSample("51","50","1"),r4eSample("1","50","48"),
  r4eSample("0","50","51"),r4eSample("0","-50","50"),
  r4eSample("0","99999999999999999999999999","0"),
  append(r4eSample("0","50","50"),[]byte(" {}")...),
 }
 for i,raw:=range samples{
  if s,err:=ParseOpenRouterDailyKey(raw,a,b);err==nil{t.Fatalf("tamper %d got %+v",i,s)}
 }
}
func TestOpenRouterNativeUTCClockAndSnapshotHolds(t *testing.T) {
 a,b:=r4eTimes();valid:=r4eSample("4","50","46")
 late:=time.Date(2026,12,7,0,0,1,0,time.UTC)
 for _,tc:=range []struct{a,b time.Time}{
  {time.Time{},b},{a,time.Time{}},{b,a},{a,a.Add(2*time.Minute)},
  {time.Date(2026,12,6,23,59,59,0,time.UTC),late},
 }{
  if _,err:=ParseOpenRouterDailyKey(valid,tc.a,tc.b);err==nil{t.Fatalf("clock %+v",tc)}
 }
 berlin:=time.FixedZone("Berlin",3600)
 local:=time.Date(2026,12,6,1,0,0,0,berlin)
 s,err:=ParseOpenRouterDailyKey(valid,local,local.Add(time.Second))
 if err!=nil||s.WindowStartUTC.Format(time.RFC3339)!="2026-12-06T00:00:00Z" {t.Fatalf("utc failed: %+v %v",s,err)}
}
func TestOpenRouterNativeDuplicateObjectMembersFailClosed(t *testing.T) {
 a,b:=r4eTimes()
 cases:=[][]byte{
  []byte("{\"data\":{\"is_management_key\":true,\"is_management_key\":false,\"is_provisioning_key\":false,\"free_model_daily_requests\":{\"used\":0,\"limit\":50,\"remaining\":50}}}"),
  []byte("{\"data\":{\"is_management_key\":false,\"is_provisioning_key\":true,\"is_provisioning_key\":false,\"free_model_daily_requests\":{\"used\":0,\"limit\":50,\"remaining\":50}}}"),
  []byte("{\"data\":{\"is_management_key\":false,\"is_provisioning_key\":false,\"free_model_daily_requests\":{\"used\":49,\"used\":0,\"limit\":50,\"remaining\":50}}}"),
  []byte("{\"data\":{\"is_management_key\":false,\"is_provisioning_key\":false,\"free_model_daily_requests\":{\"used\":0,\"limit\":50,\"remaining\":0,\"remaining\":50}}}"),
  []byte("{\"data\":{\"is_management_key\":false,\"is_provisioning_key\":false,\"nested\":{\"unknown\":1,\"unknown\":2},\"free_model_daily_requests\":{\"used\":0,\"limit\":50,\"remaining\":50}}}"),
  []byte("{\"data\":{},\"data\":{\"is_management_key\":false,\"is_provisioning_key\":false,\"free_model_daily_requests\":{\"used\":0,\"limit\":50,\"remaining\":50}}}"),
 }
 for i,raw:=range cases {
  if signal,err:=ParseOpenRouterDailyKey(raw,a,b);err==nil{
   t.Fatalf("duplicate object member %d accepted: %+v",i,signal)
  }
 }
 valid:=r4eSample("0","50","50")
 if _,err:=ParseOpenRouterDailyKey(valid,a,b);err!=nil{t.Fatalf("unique valid JSON rejected: %v",err)}
}

func TestOpenRouterNativePacingStillNeedsExternalAuthority(t *testing.T) {
 a,b:=r4eTimes()
 s,err:=ParseOpenRouterDailyKey(r4eSample("0","50","50"),a,b)
 if err!=nil{t.Fatal(err)}
 snap:=s.ShadowSnapshot()
 key:="openrouter-account-free-daily-unverified"
 if got:=Evaluate(snap,Proposal{AttemptID:"test",Units:map[string]int64{key:1}});got.Feasible{t.Fatalf("native sensor self-authenticated %+v",got)}
 // Deliberately SYNTHETIC external authority overlay, never a live grant.
 snap.FreeOnly=true;snap.CoverageComplete=true;snap.SharedLedgerKnown=true
 snap.ManualAuthorized=true;snap.AttemptHistoryKnown=true
 for k,cap:=range []int64{2,3,2,3}{
  snap.Now=s.WindowStartUTC.Add(time.Duration(6*k)*time.Hour).Add(10*time.Minute)
  snap.ObservedAt=snap.Now
  p:=Proposal{AttemptID:fmt.Sprintf("slice%d",k),Units:map[string]int64{key:cap}}
  if got:=Evaluate(snap,p);!got.Feasible{t.Fatalf("synthetic cap %d got %+v",k,got)}
  p.Units[key]=cap+1
  if got:=Evaluate(snap,p);got.Feasible||got.Reason!="SLICE_CAP:"+key{t.Fatalf("overflow %d %+v",k,got)}
 }
}
