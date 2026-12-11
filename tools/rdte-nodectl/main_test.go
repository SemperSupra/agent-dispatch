package main

import (
 "context"
 "encoding/json"
 "fmt"
 "net/http"
 "net/http/httptest"
 "strings"
 "sync/atomic"
 "testing"
 "time"
)

const testAuthorityRepo = "example/private-authority"

func testPlan()Plan{
 return Plan{
  Schema:"rdte-ephemeral-node-claim/v1",State:"CLAIMED",RequestIssue:1002,
  SourceIssue:480,ClaimCommentID:42,Provider:"github-actions",
  PublicRepo:publicRepo,HeadBranch:"rdte/truenas-owner-stock-t5-r2-20261211",
  HeadSHA:"0201c178cb34d6ea8902bbac548dc95d3919b648",
  BaseBranch:"rdte/truenas-doe-cold-native-20261211",
  Workflow:".github/workflows/qualify-truenas-owner-stock-t5-r2-one-shot.yml",
  ManifestPath:"config/truenas-owner-stock-t5-r2-20261211.json",
  ManifestBlob:"062bf4792bf6d355ccb7e376e2848cf5d131acd3",
  Target:"26.0.0-BETA.3",Runtime:"stock",MaxHeavyweightGuests:1,Attempt:1,
  ConsumerCapsules:[]string{},NoRetry:true,
 }
}
func claimComment(p Plan,author string,edited bool)string{
 p.ClaimCommentID=0
 raw,_:=json.Marshal(p)
 stamp:="2026-12-11T13:30:00Z"
 newer:=stamp
 if edited{newer="2026-12-11T13:31:00Z"}
 obj:=map[string]any{
  "body":"### CLAIM\n\n" + "```json\n"+string(raw)+"\n```",
  "created_at":stamp,"updated_at":newer,
  "issue_url":"https://api.github.com/repos/"+testAuthorityRepo+"/issues/1002",
  "user":map[string]string{"login":author},
 }
 b,_:=json.Marshal(obj);return string(b)
}
func clientFor(t *testing.T, handler func(http.ResponseWriter,*http.Request))Client{
 t.Helper()
 srv:=httptest.NewServer(http.HandlerFunc(handler))
 t.Cleanup(srv.Close)
 return Client{HTTP:&http.Client{Timeout:time.Second*3},Base:srv.URL,Token:"test-only",AuthorityRepo:testAuthorityRepo,CoordinatorLogin:"mark-e-deyoung"}
}
func testHandler(t *testing.T,p Plan,postCounter *int,invalidAuthor bool)func(http.ResponseWriter,*http.Request){
 t.Helper()
 return func(w http.ResponseWriter,r *http.Request){
  w.Header().Set("Content-Type","application/json")
  switch {
  case r.URL.Path=="/repos/"+testAuthorityRepo+"/issues/comments/42":
   author:="mark-e-deyoung";if invalidAuthor{author="untrusted"}
   fmt.Fprint(w,claimComment(p,author,false))
  case r.URL.Path=="/repos/"+testAuthorityRepo+"/issues/1002":
   fmt.Fprint(w,`{"number":1002,"state":"open"}`)
  case strings.HasPrefix(r.URL.Path,"/repos/"+publicRepo+"/branches/"):
   fmt.Fprintf(w,`{"commit":{"sha":"%s"}}`,p.HeadSHA)
  case r.URL.Path=="/repos/"+publicRepo+"/pulls" && r.Method=="GET":
   fmt.Fprint(w,"[]")
  case r.URL.Path=="/repos/"+publicRepo+"/actions/runs":
   fmt.Fprint(w,`{"workflow_runs":[]}`)
  case r.URL.Path=="/repos/"+publicRepo+"/pulls" && r.Method=="POST":
   *postCounter++
   w.WriteHeader(http.StatusCreated)
   fmt.Fprint(w,`{"number":1523,"html_url":"https://github.com/SemperSupra/agent-dispatch/pull/1523"}`)
  default:
   t.Errorf("unexpected API request %s %s",r.Method,r.URL)
   http.Error(w,"unexpected",http.StatusNotFound)
  }
 }
}
func TestValidatePlanFailClosed(t *testing.T){
 good:=testPlan()
 if err:=validatePlan(good);err!=nil{t.Fatal(err)}
 bad:=good;bad.NoRetry=false
 if err:=validatePlan(bad);err==nil{t.Fatal("replay admitted")}
 bad=good;bad.MaxHeavyweightGuests=2
 if err:=validatePlan(bad);err==nil{t.Fatal("multiple heavyweight guests admitted")}
 bad=good;bad.ConsumerCapsules=[]string{"unregistered"}
 if err:=validatePlan(bad);err==nil{t.Fatal("unreviewed consumer admitted")}
 bad=good;bad.Workflow=".github/workflows/arbitrary.yml"
 if err:=validatePlan(bad);err==nil{t.Fatal("arbitrary workflow admitted")}
 bad=good;bad.HeadSHA=strings.Repeat("a",39)
 if err:=validatePlan(bad);err==nil{t.Fatal("non-SHA source admitted")}
}
func TestStartRequiresClaimAndDoesNotReplay(t *testing.T){
 p:=testPlan()
 count:=0
 c:=clientFor(t,testHandler(t,p,&count,false))
 ctx:=context.Background()
 dry,err:=start(ctx,c,p,false)
 if err!=nil{t.Fatal(err)}
 if count!=0{t.Fatal("dry-run made a mutation")}
 state:=dry.(map[string]any)["state"]
 if state!="VERIFIED_CLAIM_DRY_RUN"{t.Fatal(state)}
 live,err:=start(ctx,c,p,true)
 if err!=nil{t.Fatal(err)}
 if count!=1{t.Fatalf("expected one PR mutation, got %d",count)}
 if live.(map[string]any)["state"]!="START_REQUESTED_RUN_NOT_YET_OBSERVED"{t.Fatal(live)}
 bad:=clientFor(t,testHandler(t,p,&count,true))
 if _,err=start(ctx,bad,p,true);err==nil{t.Fatal("untrusted claim author admitted")}
 if count!=1{t.Fatal("untrusted source mutated repository")}
}
func TestStopPreviewPinsIdentityAndNeverWrites(t *testing.T) {
	p := testPlan()
	for _, tc := range []struct {
		name    string
		status  string
		attempt int
		source  string
		apply   bool
		state   string
		errText string
	}{
		{"active preview", "in_progress", 1, p.HeadSHA, false, "ACTIVE_CANCELLATION_UNAVAILABLE", ""},
		{"active apply blocked", "in_progress", 1, p.HeadSHA, true, "", "active cancellation unavailable"},
		{"queued apply blocked", "queued", 1, p.HeadSHA, true, "", "active cancellation unavailable"},
		{"terminal preview", "completed", 1, p.HeadSHA, false, "ALREADY_TERMINAL_NO_NEW_EFFECT", ""},
		{"terminal apply stays a no-op", "completed", 1, p.HeadSHA, true, "ALREADY_TERMINAL_NO_NEW_EFFECT", ""},
		{"newer attempt refused", "in_progress", 2, p.HeadSHA, true, "", "native run identity mismatch"},
		{"foreign source refused", "in_progress", 1, strings.Repeat("1", 40), true, "", "native run identity mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/repos/"+publicRepo+"/actions/runs/123" {
					t.Errorf("unexpected provider operation: %s %s", r.Method, r.URL.Path)
					http.Error(w, "unexpected provider operation", http.StatusMethodNotAllowed)
					return
				}
				reads.Add(1)
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"id":123,"path":"%s","head_sha":"%s","head_branch":"%s","run_attempt":%d,"status":"%s","repository":{"full_name":"%s"}}`, p.Workflow, tc.source, p.HeadBranch, tc.attempt, tc.status, publicRepo)
			})
			// The fixture client presents a token, but the local plan supplies no stop authority.
			out, err := stop(context.Background(), c, p, 123, tc.apply)
			if count := reads.Load(); count != 1 {
				t.Fatalf("expected one exact workflow metadata GET, got %d", count)
			}
			if tc.errText != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errText) || out != (ActionResult{}) {
					t.Fatalf("unexpected stop output: %+v, %v", out, err)
				}
				return
			}
			if err != nil || out.State != tc.state || out.RunAttempt != 1 || out.SourceSHA != p.HeadSHA || out.Retirement != "UNKNOWN_REQUIRES_INDEPENDENT_RECEIPT" {
				t.Fatalf("unexpected stop preview: %+v, %v", out, err)
			}
		})
	}
}

func TestAPIRejectsNonStartMutationBeforeTransport(t *testing.T) {
	c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected provider operation: %s %s", r.Method, r.URL.Path)
		http.Error(w, "unexpected provider operation", http.StatusMethodNotAllowed)
	})
	for _, operation := range []struct{ method, path string }{
		{http.MethodPost, "/repos/" + publicRepo + "/actions/runs/123/cancel"},
		{http.MethodDelete, "/repos/" + publicRepo + "/pulls"},
		{http.MethodPost, "/repos/example/foreign/pulls"},
	} {
		err := c.call(context.Background(), operation.method, operation.path, nil, nil)
		if err == nil || err.Error() != "unapproved API mutation path" {
			t.Fatalf("expected mutation route refusal for %s %s: %v", operation.method, operation.path, err)
		}
	}
}
func TestRunSourceDriftRefused(t *testing.T){
 p:=testPlan()
 c:=clientFor(t,func(w http.ResponseWriter,r *http.Request){
  fmt.Fprintf(w,`{"id":123,"path":"%s","head_sha":"%s","head_branch":"%s","run_attempt":1,"status":"in_progress","repository":{"full_name":"%s"}}`,p.Workflow,strings.Repeat("1",40),p.HeadBranch,publicRepo)
 })
 if _,err:=readRun(context.Background(),c,p,123);err==nil{t.Fatal("foreign run/source accepted")}
}

func TestEvidenceBindsJobRowsToTheAttempt(t *testing.T) {
	p := testPlan()
	const runPath = "/repos/" + publicRepo + "/actions/runs/123"
	for _, tc := range []struct {
		name     string
		run      int64
		attempt  int
		source   string
		accepted bool
	}{
		{"exact", 123, 1, p.HeadSHA, true},
		{"newer attempt", 123, 2, p.HeadSHA, false},
		{"foreign run", 124, 1, p.HeadSHA, false},
		{"different source", 123, 1, strings.Repeat("1", 40), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method != http.MethodGet {
					t.Errorf("unexpected write: %s %s", r.Method, r.URL.Path)
					http.Error(w, "unexpected write", http.StatusMethodNotAllowed)
					return
				}
				switch r.URL.Path {
				case runPath:
					fmt.Fprintf(w, `{"id":123,"path":"%s","head_sha":"%s","head_branch":"%s","run_attempt":1,"status":"completed","conclusion":"success","repository":{"full_name":"%s"}}`, p.Workflow, p.HeadSHA, p.HeadBranch, publicRepo)
				case runPath + "/jobs", runPath + "/attempts/1/jobs":
					if r.URL.Path == runPath+"/jobs" {
						t.Error("queried the latest job list without an attempt pin")
					}
					fmt.Fprintf(w, `{"jobs":[{"id":456,"run_id":%d,"run_attempt":%d,"head_sha":"%s"}]}`, tc.run, tc.attempt, tc.source)
				case runPath + "/artifacts":
					if !tc.accepted {
						t.Error("mismatched job rows reached the artifact read")
					}
					fmt.Fprint(w, `{"artifacts":[]}`)
				default:
					t.Errorf("unbound job read: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			})
			result, err := evidence(context.Background(), c, p, 123)
			if !tc.accepted {
				if err == nil || result != nil {
					t.Fatalf("mismatched job evidence accepted: %v", result)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if result.(map[string]any)["artifact_attempt_binding"] != "RUN_SCOPED_UNVERIFIED" {
				t.Fatalf("artifact attempt scope was not explicit: %v", result)
			}
		})
	}
}

func TestReadOnlyDenialPreservesBoundedProviderMetadata(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		headers map[string]string
		want    string
	}{
		{
			name: "primary limit", status: http.StatusForbidden,
			headers: map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1769445000"},
			want: "rate_limit_remaining=0 rate_limit_reset_unix=1769445000 retry_after_seconds=unknown",
		},
		{
			name: "retry delay", status: http.StatusTooManyRequests,
			headers: map[string]string{"Retry-After": "120"},
			want: "rate_limit_remaining=unknown rate_limit_reset_unix=unknown retry_after_seconds=120",
		},
		{
			name: "unknown denial", status: http.StatusForbidden,
			headers: map[string]string{"X-RateLimit-Remaining": "private-marker", "Retry-After": "99999999999999999999"},
			want: "rate_limit_remaining=unknown rate_limit_reset_unix=unknown retry_after_seconds=unknown",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
					t.Error("expected one anonymous GET")
				}
				for name, value := range tc.headers {
					w.Header().Set(name, value)
				}
				http.Error(w, "private-marker", tc.status)
			})
			c.Token = ""
			err := c.call(context.Background(), http.MethodGet, "/repos/"+publicRepo+"/actions/runs/123", nil, nil)
			if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d for GET", tc.status)) ||
				!strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private-marker") {
				t.Fatalf("unexpected provider read diagnostic: %v", err)
			}
			if count := calls.Load(); count != 1 {
				t.Fatalf("expected one GET, got %d", count)
			}
		})
	}
}
func TestClaimParseTrailingAndEditedRejected(t *testing.T){
 p:=testPlan();raw,_:=json.Marshal(p)
 if _,err:=parsePlan(strings.NewReader(string(raw)+"{}"));err==nil{t.Fatal("trailing data accepted")}
 count:=0
 c:=clientFor(t,func(w http.ResponseWriter,r *http.Request){
  if strings.Contains(r.URL.Path,"/issues/comments/"){
   fmt.Fprint(w,claimComment(p,"mark-e-deyoung",true));return
  }
  if strings.Contains(r.URL.Path,"/issues/1002"){fmt.Fprint(w,`{"number":1002,"state":"open"}`);return}
  count++;http.Error(w,"unexpected",404)
 })
 if err:=verifyClaim(context.Background(),c,p);err==nil{t.Fatal("edited coordinator claim accepted")}
 if count!=0{t.Fatal("edited coordinator claim proceeded")}
}

func TestClaimCommentMustBelongToRequestIssue(t *testing.T){
 p:=testPlan()
 c:=clientFor(t,func(w http.ResponseWriter,r *http.Request){
  if strings.Contains(r.URL.Path,"/issues/comments/"){
   fmt.Fprint(w,strings.Replace(claimComment(p,"mark-e-deyoung",false),"/issues/1002","/issues/999",1))
   return
  }
  http.Error(w,"unexpected",404)
 })
 if err:=verifyClaim(context.Background(),c,p);err==nil{t.Fatal("valid owner comment on wrong issue admitted")}
}
