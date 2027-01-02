// Command method-gate validates offline experimental receipt mechanics.
// It does not grade methodology efficacy, authenticate native provider state,
// certify independent actors, or authorize DLE/production actions.
package main

import (
 "bytes"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "os"
 "regexp"
 "strings"
)

const maxReceipt = 131072
const schema = "semper-supra.method-gate/v1"

type Control struct {
 TestsRun int `json:"tests_run"`
 Skipped int `json:"skipped"`
 Passed bool `json:"passed"`
 NoFaultPassed bool `json:"no_fault_passed"`
}
type Case struct {
 ID string `json:"id"`
 Expected string `json:"expected"`
 Observed string `json:"observed"`
}
type Cost struct {
 OracleCalls int `json:"oracle_calls"`
 WallMillis int `json:"wall_millis"`
 ReviewMillis *int `json:"review_millis"`
}
type Receipt struct {
 Schema string `json:"schema"`
 CheckoutSHA string `json:"checkout_sha"`
 SourceSHA256 string `json:"source_sha256"`
 Subject string `json:"subject"`
 Control Control `json:"control"`
 Cases []Case `json:"cases"`
 Cost Cost `json:"cost"`
 ClaimedIndependentResults int `json:"claimed_independent_results"`
 SameAncestry bool `json:"same_ancestry"`
}
type Verdict struct {
 Schema string `json:"schema"`
 Classification string `json:"classification"`
 Cases int `json:"cases"`
 PassCount int `json:"pass_count"`
 SourceVerified bool `json:"source_verified"`
 IndependenceVerified bool `json:"independence_verified"`
 CostMeasured bool `json:"cost_measured"`
 Reason string `json:"reason,omitempty"`
}

var hex40 = regexp.MustCompile("^[0-9a-f]{40}$")
var hex64 = regexp.MustCompile("^[0-9a-f]{64}$")
var idPattern = regexp.MustCompile("^[a-z0-9][a-z0-9._/-]{2,100}$")

// rejectDuplicateKeys traverses JSON tokens, refusing ambiguity even inside
// nested controls or case records. DisallowUnknownFields alone does not reject
// duplicate keys in Go's encoding/json decoder.
func rejectDuplicateKeys(raw []byte) error {
 d:=json.NewDecoder(bytes.NewReader(raw))
 var value func() error
 value=func() error {
  token,err:=d.Token()
  if err!=nil{return err}
  delim,ok:=token.(json.Delim)
  if !ok{return nil}
  switch delim {
  case '{':
   seen:=map[string]bool{}
   for d.More() {
    token,err=d.Token()
    if err!=nil{return err}
    key,ok:=token.(string)
    if !ok{return errors.New("JSON_OBJECT_KEY_INVALID")}
    if seen[key]{return errors.New("DUPLICATE_JSON_FIELD")}
    seen[key]=true
    if err:=value();err!=nil{return err}
   }
   end,err:=d.Token()
   if err!=nil||end!=json.Delim('}') {return errors.New("INVALID_JSON_OBJECT")}
  case '[':
   for d.More(){if err:=value();err!=nil{return err}}
   end,err:=d.Token()
   if err!=nil||end!=json.Delim(']') {return errors.New("INVALID_JSON_ARRAY")}
  default:
   return errors.New("INVALID_JSON_DELIMITER")
  }
  return nil
 }
 if err:=value();err!=nil{return err}
 if _,err:=d.Token();err!=io.EOF{return errors.New("TRAILING_JSON_DATA")}
 return nil
}

func parse(raw []byte) (Receipt, error) {
 var r Receipt
 if len(raw)<20 || len(raw)>maxReceipt { return r,errors.New("RECEIPT_BYTES_DENIED") }
 if err:=rejectDuplicateKeys(raw);err!=nil{return r,errors.New("RECEIPT_JSON_DENIED")}
 d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
 if err:=d.Decode(&r);err!=nil {return r,errors.New("RECEIPT_JSON_DENIED")}
 var trailing any
 if err:=d.Decode(&trailing);err!=io.EOF {return r,errors.New("RECEIPT_TRAILING_DATA")}
 return r,nil
}

func validate(raw, source []byte, trustedCheckout string) Verdict {
 v:=Verdict{Schema:"semper-supra.method-gate-verdict/v1",Classification:"NOT_ADMISSIBLE"}
 r,err:=parse(raw)
 fail:=func(reason string) Verdict { v.Reason=reason;return v }
 if err!=nil{return fail(err.Error())}
 if r.Schema!=schema {return fail("SCHEMA_DENIED")}
 if !hex40.MatchString(r.CheckoutSHA) || !hex40.MatchString(trustedCheckout) || r.CheckoutSHA!=trustedCheckout {
   return fail("CHECKOUT_IDENTITY_MISMATCH")
 }
 if !hex64.MatchString(r.SourceSHA256) {return fail("SOURCE_DIGEST_FORMAT_DENIED")}
 sha:=sha256.Sum256(source)
 if hex.EncodeToString(sha[:])!=r.SourceSHA256 {return fail("SOURCE_BYTES_MISMATCH")}
 v.SourceVerified=true
 if !idPattern.MatchString(r.Subject) {return fail("SUBJECT_ID_DENIED")}
 if !r.Control.Passed || !r.Control.NoFaultPassed || r.Control.TestsRun<1 || r.Control.Skipped!=0 {
   return fail("REFERENCE_CONTROL_FAILED")
 }
 if len(r.Cases)<1 || len(r.Cases)>256 {return fail("CASE_COUNT_DENIED")}
 ids:=make(map[string]bool,len(r.Cases))
 for _,c:=range r.Cases {
   if !idPattern.MatchString(c.ID) || ids[c.ID] {return fail("CASE_ID_INVALID_OR_DUPLICATE")}
   ids[c.ID]=true
   if c.Expected!="ACCEPT" && c.Expected!="DENY" {return fail("CASE_EXPECTED_INVALID")}
   if c.Observed!="ACCEPT" && c.Observed!="DENY" && c.Observed!="ERROR" {return fail("CASE_OBSERVED_INVALID")}
   if c.Expected==c.Observed {v.PassCount++}
 }
 v.Cases=len(r.Cases)
 if v.PassCount!=v.Cases {return fail("REFERENCE_OR_CASE_FAILED")}
 if r.Cost.OracleCalls<len(r.Cases) || r.Cost.WallMillis<0 || (r.Cost.ReviewMillis!=nil && *r.Cost.ReviewMillis<0) {
   return fail("COST_LEDGER_INVALID")
 }
 if r.SameAncestry && r.ClaimedIndependentResults>1 {return fail("DEPENDENT_EVIDENCE_INFLATED")}
 if r.ClaimedIndependentResults<0 {return fail("INDEPENDENCE_COUNT_INVALID")}
 // Neither a source hash nor a claim of independent actors is external
 // attestation. This gate intentionally never sets IndependenceVerified=true.
 v.CostMeasured=r.Cost.ReviewMillis!=nil
 v.Classification="ADMISSIBLE_FOR_REVIEW"
 return v
}
func main() {
 receiptPath:=flag.String("receipt","","bounded receipt JSON")
 sourcePath:=flag.String("source","","exact source file under review")
 checkout:=flag.String("checkout","","trusted observed SHA-1 Git commit")
 flag.Parse()
 if *receiptPath==""||*sourcePath==""||*checkout=="" {fmt.Fprintln(os.Stderr,"USAGE_DENIED");os.Exit(2)}
 raw,err:=os.ReadFile(*receiptPath);if err!=nil {fmt.Fprintln(os.Stderr,"RECEIPT_READ_FAILED");os.Exit(2)}
 source,err:=os.ReadFile(*sourcePath);if err!=nil {fmt.Fprintln(os.Stderr,"SOURCE_READ_FAILED");os.Exit(2)}
 verdict:=validate(raw,source,strings.TrimSpace(*checkout))
 b,_:=json.Marshal(verdict);fmt.Println(string(b))
 if verdict.Classification!="ADMISSIBLE_FOR_REVIEW"{os.Exit(1)}
}
