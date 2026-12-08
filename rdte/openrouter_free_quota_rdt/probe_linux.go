//go:build linux

// Package readprobe is a read-only OpenRouter free quota transport donor.
// It does NOT authenticate shared account/organization coverage or allocate
// a free-model request permit. The data remains an untrusted observation.
package readprobe

import (
 "context"
 "errors"
 "io"
 "mime"
 "net/http"
 "strings"
 "time"

 quota "../freequota"
)

const endpoint = "https://openrouter.ai/api/v1/key"
const maxBody = 16384

var (
 ErrMissingCredential=errors.New("READONLY_PROBE_KEY_MISSING")
 ErrProviderTransport=errors.New("READONLY_PROBE_TRANSPORT_HOLD")
 ErrProviderResponse=errors.New("READONLY_PROBE_RESPONSE_HOLD")
 ErrProviderPayload=errors.New("READONLY_PROBE_BODY_HOLD")
)

// Observe issues exactly one GET to OpenRouter's fixed HTTPS key-metadata
// endpoint. Caller owns the short-lived inference key and authorization.
// Network, TLS, scope and rate policy are NOT independently attested by
// this function, and success cannot grant a shared quota reservation.
// A supplied HTTP client is for a trusted caller or fake tests only; redirect
// policy is always overwritten to prevent forwarding Authorization elsewhere.
func Observe(ctx context.Context, key string, client *http.Client) (quota.OpenRouterDailySignal,error) {
 empty:=quota.OpenRouterDailySignal{}
 if ctx==nil||strings.TrimSpace(key)==""||strings.ContainsAny(key,"\r\n") {
  return empty,ErrMissingCredential
 }
 ctx,cancel:=context.WithTimeout(ctx,15*time.Second)
 defer cancel()
 req,err:=http.NewRequestWithContext(ctx,http.MethodGet,endpoint,nil)
 if err!=nil{return empty,ErrProviderTransport}
 req.Header.Set("Authorization","Bearer "+key)
 req.Header.Set("Accept","application/json")
 req.Header.Set("User-Agent","SemperSupra-openrouter-free-quota-sensor/1")
 effective:=http.Client{Timeout:15*time.Second}
 if client!=nil{effective=*client}
 effective.CheckRedirect=func(_ *http.Request,_ []*http.Request)error{return http.ErrUseLastResponse}
 started:=time.Now().UTC()
 resp,err:=effective.Do(req)
 observed:=time.Now().UTC()
 if err!=nil{return empty,ErrProviderTransport}
 defer resp.Body.Close()
 if resp.StatusCode!=http.StatusOK{return empty,ErrProviderResponse}
 mediaType,_,err:=mime.ParseMediaType(resp.Header.Get("Content-Type"))
 if err!=nil||mediaType!="application/json"{return empty,ErrProviderResponse}
 raw,err:=io.ReadAll(io.LimitReader(resp.Body,maxBody+1))
 if err!=nil||len(raw)==0||len(raw)>maxBody{return empty,ErrProviderPayload}
 signal,err:=quota.ParseOpenRouterDailyKey(raw,started,observed)
 if err!=nil{return empty,ErrProviderPayload}
 // A transport response must never promote an arbitrary payload to quota
 // authority. The independent AD #20 shared ledger/lease remains required.
 if signal.MayAuthorizeInference||signal.AuthenticatedProviderSource||signal.SharedLedgerKnown {
  return empty,ErrProviderPayload
 }
 return signal,nil
}
