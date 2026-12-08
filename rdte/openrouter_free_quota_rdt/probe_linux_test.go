//go:build linux
package readprobe

import (
 "context"
 "errors"
 "fmt"
 "io"
 "net/http"
 "strings"
 "testing"
)
type roundTripFunc func(*http.Request)(*http.Response,error)
func (f roundTripFunc)RoundTrip(req *http.Request)(*http.Response,error){return f(req)}
func response(status int, contentType, body string)*http.Response{
 return &http.Response{StatusCode:status,Body:io.NopCloser(strings.NewReader(body)),Header:http.Header{"Content-Type":[]string{contentType}}}
}
const validBody="{\"data\":{\"is_management_key\":false,\"is_provisioning_key\":false,\"label\":\"PRIVATE_PROVIDER_LABEL\",\"key\":\"sk-or-v1-DONT_LEAK\",\"free_model_daily_requests\":{\"used\":4,\"limit\":50,\"remaining\":46}}}"

func TestOneExactHTTPSGETAndNoAuthority(t *testing.T){
 calls:=0
 client:=&http.Client{Transport:roundTripFunc(func(r *http.Request)(*http.Response,error){
  calls++
  if r.Method!="GET"||r.URL.String()!=endpoint||r.Body!=nil{
   t.Fatalf("unexpected request %s %s",r.Method,r.URL)
  }
  if r.Header.Get("Authorization")!="Bearer FAKE_TEST_KEY"||r.Header.Get("Accept")!="application/json"{t.Fatal("missing authorized request identity")}
  return response(200,"application/json; charset=utf-8",validBody),nil
 })}
 result,err:=Observe(context.Background(),"FAKE_TEST_KEY",client)
 if err!=nil||calls!=1{t.Fatalf("expected one GET, got %d: %v",calls,err)}
 if result.Remaining!=46||result.Used!=4||result.Limit!=50 {t.Fatalf("wrong counter %+v",result)}
 if result.MayAuthorizeInference||result.AuthenticatedProviderSource||result.SharedLedgerKnown||result.ReservationState!="NOT_RESERVED"{t.Fatal("untrusted response issued quota grant")}
 rendered:=fmt.Sprintf("%+v",result)
 for _,secret:=range []string{"FAKE_TEST_KEY","PRIVATE_PROVIDER_LABEL","sk-or-v1","DONT_LEAK"}{
  if strings.Contains(rendered,secret){t.Fatalf("secret escaped: %s",secret)}
 }
}
func TestRedirectIsNeverFollowedOrBearerForwarded(t *testing.T){
 calls:=0
 client:=&http.Client{Transport:roundTripFunc(func(r *http.Request)(*http.Response,error){
  calls++
  if r.URL.String()!=endpoint{t.Fatal("redirect forwarded to a different host")}
  resp:=response(302,"application/json","{}")
  resp.Header.Set("Location","https://example.invalid/leak")
  return resp,nil
 }),CheckRedirect:func(_ *http.Request,_ []*http.Request)error{return nil}}
 _,err:=Observe(context.Background(),"FAKE_TEST_KEY",client)
 if !errors.Is(err,ErrProviderResponse)||calls!=1 {t.Fatalf("redirect not blocked: %v, calls=%d",err,calls)}
}
func TestEmptyOrInvalidCredentialDoesNotTouchTransport(t *testing.T){
 calls:=0
 client:=&http.Client{Transport:roundTripFunc(func(r *http.Request)(*http.Response,error){
  calls++;return response(200,"application/json",validBody),nil
 })}
 for _,key:=range []string{"","\n","FAKE\nINJECT","FAKE\rINJECT"}{
  _,err:=Observe(context.Background(),key,client)
  if !errors.Is(err,ErrMissingCredential){t.Fatalf("invalid key reached HTTP: %q, %v",key,err)}
 }
 if calls!=0{t.Fatal("unauthorized transport called")}
}
func TestProviderErrorDoesNotReflectBodyOrCredential(t *testing.T){
 for _,status:=range []int{401,403,429,500}{
  client:=&http.Client{Transport:roundTripFunc(func(r *http.Request)(*http.Response,error){
   return response(status,"application/json","PRIVATE_PROVIDER_ERROR:sk-or-v1-SECRET"),nil
  })}
  _,err:=Observe(context.Background(),"FAKE_TEST_KEY",client)
  if !errors.Is(err,ErrProviderResponse){t.Fatalf("status %d: %v",status,err)}
  if strings.Contains(err.Error(),"PRIVATE")||strings.Contains(err.Error(),"sk-or")||strings.Contains(err.Error(),"FAKE_TEST_KEY"){t.Fatal("provider secret reflected in error")}
 }
}
func TestRejectOversizeInvalidMediaAndMalformedJSON(t *testing.T){
 cases:=[]struct{kind,contentType,body string}{
  {"oversized","application/json",strings.Repeat("x",maxBody+20)},
  {"wrong_media","text/html",validBody},
  {"invalid_json","application/json","{not_json"},
  {"duplicate_key","application/json","{\"data\":{\"is_management_key\":false,\"is_management_key\":false,\"is_provisioning_key\":false,\"free_model_daily_requests\":{\"used\":0,\"limit\":50,\"remaining\":50}}}"},
  {"missing_data","application/json","{}"},
 }
 for _,tc:=range cases{t.Run(tc.kind,func(t *testing.T){
  calls:=0
  client:=&http.Client{Transport:roundTripFunc(func(r *http.Request)(*http.Response,error){
   calls++;return response(200,tc.contentType,tc.body),nil
  })}
  _,err:=Observe(context.Background(),"FAKE_TEST_KEY",client)
  if err==nil||calls!=1 {t.Fatalf("invalid payload %s: %v calls=%d",tc.kind,err,calls)}
 })}
}
func TestTransportFailureNoDiagnosticLeakAndNoRetry(t *testing.T){
 calls:=0
 client:=&http.Client{Transport:roundTripFunc(func(r *http.Request)(*http.Response,error){
  calls++;return nil,errors.New("FAKE_TEST_KEY PRIVATE_TRANSPORT_DIAGNOSTIC")
 })}
 _,err:=Observe(context.Background(),"FAKE_TEST_KEY",client)
 if !errors.Is(err,ErrProviderTransport)||calls!=1{t.Fatalf("provider retry/leak: %v calls=%d",err,calls)}
 if strings.Contains(err.Error(),"PRIVATE_TRANSPORT_DIAGNOSTIC")||strings.Contains(err.Error(),"FAKE_TEST_KEY"){t.Fatal("key or low-trust transport reflected")}
}
