package main
import (
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "strings"
 "testing"
)
func fixture() ([]byte,[]byte,string) {
 source:=[]byte("public synthetic source\n")
 digest:=sha256.Sum256(source)
 checkout:=strings.Repeat("a",40)
 r:=Receipt{
   Schema:schema,CheckoutSHA:checkout,SourceSHA256:hex.EncodeToString(digest[:]),
   Subject:"public/packet-001",Control:Control{TestsRun:11,Skipped:0,Passed:true,NoFaultPassed:true},
   Cases:[]Case{{ID:"accept-valid-001",Expected:"ACCEPT",Observed:"ACCEPT"},
     {ID:"deny-invalid-001",Expected:"DENY",Observed:"DENY"}},
   Cost:Cost{OracleCalls:2,WallMillis:12,ReviewMillis:nil},
   ClaimedIndependentResults:1,SameAncestry:true,
 }
 raw,_:=json.Marshal(r)
 return raw,source,checkout
}
func change(t *testing.T,edit func(*Receipt)) ([]byte,[]byte,string) {
 t.Helper()
 raw,src,checkout:=fixture()
 var r Receipt
 if err:=json.Unmarshal(raw,&r);err!=nil {t.Fatal(err)}
 edit(&r)
 raw,_=json.Marshal(r)
 return raw,src,checkout
}
func TestValidEvidenceIsOnlyAdmissibleForReview(t *testing.T) {
 raw,source,checkout:=fixture();v:=validate(raw,source,checkout)
 if v.Classification!="ADMISSIBLE_FOR_REVIEW" || !v.SourceVerified || v.IndependenceVerified ||
   v.CostMeasured || v.PassCount!=2 {t.Fatalf("%+v",v)}
}
func TestMalformedAndEmptyAreDenied(t *testing.T) {
 _,src,sha:=fixture()
 for _,raw:=range [][]byte{nil,[]byte("{}"),[]byte("{"),[]byte("{}{}")} {
   if v:=validate(raw,src,sha);v.Classification!="NOT_ADMISSIBLE" {t.Fatalf("%+v",v)}
 }
}
func TestEmptyOrSkippedSuiteDenied(t *testing.T) {
 for _,edit:=range []func(*Receipt){
   func(r *Receipt){r.Control.TestsRun=0},
   func(r *Receipt){r.Control.Skipped=1},
   func(r *Receipt){r.Control.Passed=false},
   func(r *Receipt){r.Control.NoFaultPassed=false},
 } {
   raw,src,sha:=change(t,edit)
   if v:=validate(raw,src,sha);v.Reason!="REFERENCE_CONTROL_FAILED" {t.Fatal(v)}
 }
}
func TestUnmatchedAndErrorsNotCountedAsDenial(t *testing.T) {
 for _,actual:=range []string{"ERROR","ACCEPT"} {
   raw,src,sha:=change(t,func(r *Receipt){r.Cases[1].Observed=actual})
   if v:=validate(raw,src,sha);v.Reason!="REFERENCE_OR_CASE_FAILED"{t.Fatal(v)}
 }
}
func TestSourceAndCheckoutIdentityMandatory(t *testing.T){
 raw,src,sha:=fixture()
 if v:=validate(raw,[]byte("substituted"),sha);v.Reason!="SOURCE_BYTES_MISMATCH"{t.Fatal(v)}
 if v:=validate(raw,src,strings.Repeat("b",40));v.Reason!="CHECKOUT_IDENTITY_MISMATCH"{t.Fatal(v)}
}
func TestDuplicateCaseAndCostLedger(t *testing.T){
 raw,src,sha:=change(t,func(r *Receipt){r.Cases[1].ID=r.Cases[0].ID})
 if v:=validate(raw,src,sha);v.Reason!="CASE_ID_INVALID_OR_DUPLICATE"{t.Fatal(v)}
 raw,src,sha=change(t,func(r *Receipt){r.Cost.OracleCalls=1})
 if v:=validate(raw,src,sha);v.Reason!="COST_LEDGER_INVALID"{t.Fatal(v)}
}
func TestDependentEvidenceCannotBeIndependentCount(t *testing.T){
 raw,src,sha:=change(t,func(r *Receipt){r.ClaimedIndependentResults=2})
 if v:=validate(raw,src,sha);v.Reason!="DEPENDENT_EVIDENCE_INFLATED"{t.Fatal(v)}
}
func TestReviewTimeUnknownIsNotZero(t *testing.T) {
 raw,src,sha:=fixture()
 if v:=validate(raw,src,sha);v.CostMeasured {t.Fatal(v)}
 z:=0
 raw,src,sha=change(t,func(r *Receipt){r.Cost.ReviewMillis=&z})
 if v:=validate(raw,src,sha);!v.CostMeasured{t.Fatal(v)}
}
func TestUnknownFieldDenied(t *testing.T){
 raw,src,sha:=fixture()
 raw=append(raw[:len(raw)-1],[]byte(","+`"evil":true}`)...) 
 if v:=validate(raw,src,sha);v.Classification!="NOT_ADMISSIBLE"{t.Fatal(v)}
}

func TestDuplicateTopLevelAndNestedJSONFieldsDenied(t *testing.T) {
 raw,src,sha:=fixture()
 duplicateTop:=append([]byte(`{"schema":"semper-supra.method-gate/v1",`),raw[1:]...)
 if v:=validate(duplicateTop,src,sha);v.Classification!="NOT_ADMISSIBLE"{t.Fatal(v)}
 nested:=strings.Replace(string(raw),`"tests_run":11`,`"tests_run":11,"tests_run":11`,1)
 if nested==string(raw){t.Fatal("fixture changed")}
 if v:=validate([]byte(nested),src,sha);v.Classification!="NOT_ADMISSIBLE"{t.Fatal(v)}
}
