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

func testPlan()Plan{
 return Plan{
  Schema:"rdte-ephemeral-node-claim/v1",State:"CLAIMED",RequestIssue:41,
  SourceIssue:43,ClaimCommentID:42,Provider:"github-actions",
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
func clientFor(t *testing.T, handler func(http.ResponseWriter,*http.Request))Client{
 t.Helper()
 srv:=httptest.NewServer(http.HandlerFunc(handler))
 t.Cleanup(srv.Close)
 return Client{HTTP:&http.Client{Timeout:time.Second*3},Base:srv.URL,Token:"test-only"}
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
func TestStartPreviewChecksPublicPinsWithoutClaimAuthority(t *testing.T) {
	p := testPlan()
	for _, tc := range []struct {
		name, branchSource, pulls, runs, errText string
		reads int32
	}{
		{"exact preview", p.HeadSHA, `[]`, `{"workflow_runs":[]}`, "", 3},
		{"source drift", strings.Repeat("1", 40), `[]`, `{"workflow_runs":[]}`, "branch tip changed", 1},
		{"used branch", p.HeadSHA, `[{"number":1523}]`, `{"workflow_runs":[]}`, "branch already used", 2},
		{"existing workflow run", p.HeadSHA, `[]`, fmt.Sprintf(`{"workflow_runs":[{"path":%q}]}`, p.Workflow), "existing run identity", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reads atomic.Int32
			c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
				reads.Add(1)
				if r.Method != http.MethodGet {
					t.Errorf("unexpected provider write: %s %s", r.Method, r.URL.Path)
					http.Error(w, "unexpected", http.StatusMethodNotAllowed)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/repos/"+publicRepo+"/branches/"+p.HeadBranch:
					fmt.Fprintf(w, `{"commit":{"sha":"%s"}}`, tc.branchSource)
				case "/repos/" + publicRepo + "/pulls":
					if r.URL.Query().Get("state") != "all" || r.URL.Query().Get("head") != "SemperSupra:"+p.HeadBranch {
						t.Errorf("PR lookup lost the exact branch pin: %s", r.URL.RawQuery)
					}
					fmt.Fprint(w, tc.pulls)
				case "/repos/" + publicRepo + "/actions/runs":
					if r.URL.Query().Get("head_sha") != p.HeadSHA {
						t.Errorf("run lookup lost the exact source pin: %s", r.URL.RawQuery)
					}
					fmt.Fprint(w, tc.runs)
				default:
					t.Errorf("unexpected provider read: %s", r.URL.Path)
					http.NotFound(w, r)
				}
			})
			out, err := start(context.Background(), c, p, 43, false)
			if count := reads.Load(); count != tc.reads {
				t.Fatalf("expected %d public reads, got %d", tc.reads, count)
			}
			if tc.errText != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errText) || out != nil {
					t.Fatalf("unexpected start preview: %v, %v", out, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			preview := out.(map[string]any)
			if preview["state"] != "PUBLIC_START_PREVIEW_ONLY" || preview["claim_record_verified"] != false || preview["execution_authorized"] != false {
				t.Fatalf("public preview implies authority: %v", preview)
			}
		})
	}
}

func TestStartRejectsApplyAndForeignScopeBeforeTransport(t *testing.T) {
	c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected provider operation: %s %s", r.Method, r.URL.Path)
		http.Error(w, "unexpected provider operation", http.StatusMethodNotAllowed)
	})
	p := testPlan()
	if out, err := start(context.Background(), c, p, 43, true); err == nil || !strings.Contains(err.Error(), "--apply is unavailable") || out != nil {
		t.Fatalf("start apply was not refused: %v, %v", out, err)
	}
	if out, err := start(context.Background(), c, p, 0, false); err == nil || out != nil {
		t.Fatalf("missing coordinator source was not refused: %v, %v", out, err)
	}
	p.SourceIssue = 44
	if out, err := start(context.Background(), c, p, 43, false); err == nil || !strings.Contains(err.Error(), "independently supplied coordinator source issue") || out != nil {
		t.Fatalf("foreign coordinator source was not refused: %v, %v", out, err)
	}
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

func TestAPIRejectsWritesAndForeignRoutesBeforeTransport(t *testing.T) {
	c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected provider operation: %s %s", r.Method, r.URL.Path)
		http.Error(w, "unexpected provider operation", http.StatusMethodNotAllowed)
	})
	for _, operation := range []struct{ method, path, errText string }{
		{http.MethodPost, "/repos/" + publicRepo + "/pulls", "provider client is read-only"},
		{http.MethodPost, "/repos/" + publicRepo + "/actions/runs/123/cancel", "provider client is read-only"},
		{http.MethodDelete, "/repos/" + publicRepo + "/pulls", "provider client is read-only"},
		{http.MethodGet, "/repos/example/private-authority/issues/comments/42", "unapproved public repository API route"},
		{http.MethodGet, "/repos/" + publicRepo + "/../foreign/issues/comments/42", "unapproved public repository API route"},
		{http.MethodGet, "/repos/" + publicRepo + "/%2e%2e/foreign/issues/comments/42", "unapproved public repository API route"},
	} {
		err := c.call(context.Background(), operation.method, operation.path, nil)
		if err == nil || err.Error() != operation.errText {
			t.Fatalf("expected route refusal for %s %s: %v", operation.method, operation.path, err)
		}
	}
}

func TestAPIRejectsRedirectAwayFromPinnedPublicRoute(t *testing.T) {
	const expectedRoute = "/repos/" + publicRepo + "/actions/runs/123"
	c := clientFor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != expectedRoute {
			t.Errorf("unexpected redirect was followed: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		http.Redirect(w, r, "/repos/example/private-authority/issues/comments/42", http.StatusFound)
	})
	err := c.call(context.Background(), http.MethodGet, expectedRoute, nil)
	if err == nil || !strings.Contains(err.Error(), "HTTP 302 for GET") {
		t.Fatalf("expected redirect refusal: %v", err)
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
			err := c.call(context.Background(), http.MethodGet, "/repos/"+publicRepo+"/actions/runs/123", nil)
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
func TestPlanParseRejectsTrailingData(t *testing.T){
 p:=testPlan();raw,_:=json.Marshal(p)
 if _,err:=parsePlan(strings.NewReader(string(raw)+"{}"));err==nil{t.Fatal("trailing data accepted")}
}

func TestPlanParseRejectsDuplicateAndNoncanonicalFields(t *testing.T) {
 p:=testPlan()
 raw,err:=json.Marshal(p)
 if err!=nil{t.Fatal(err)}
 base:=string(raw)
 if got,err:=parsePlan(strings.NewReader(base));err!=nil || got.HeadSHA!=p.HeadSHA || got.RequestIssue!=p.RequestIssue || !got.NoRetry {
  t.Fatalf("valid synthetic plan refused or changed: %v",err)
 }
 cases:=[]struct{name,raw,want string}{
  {"identical duplicate", strings.Replace(base, `"request_issue":41`, `"request_issue":41,"request_issue":41`,1), "duplicate JSON plan key"},
  {"conflicting repository first", strings.Replace(base, `"public_repo":"SemperSupra/agent-dispatch"`, `"public_repo":"ExampleOrg/not-this-public-repo","public_repo":"SemperSupra/agent-dispatch"`,1), "duplicate JSON plan key"},
  {"conflicting attempt", strings.Replace(base, `"attempt":1`, `"attempt":2,"attempt":1`,1), "duplicate JSON plan key"},
  {"conflicting no retry", strings.Replace(base, `"no_retry":true`, `"no_retry":false,"no_retry":true`,1), "duplicate JSON plan key"},
  {"encoded duplicate key", strings.Replace(base, `"public_repo":`, `"\u0070ublic_repo":"ExampleOrg/not-this-public-repo","public_repo":`,1), "duplicate JSON plan key"},
  {"case alias", strings.Replace(base, `"head_sha":`, `"HEAD_SHA":`,1), "noncanonical JSON plan key"},
  {"unicode simple-fold alias", strings.Replace(base, `"state":"CLAIMED"`, `"ſtate":"CLAIMED"`,1), "noncanonical JSON plan key"},
  {"unicode simple-fold duplicate", strings.Replace(base, `"state":"CLAIMED"`, `"state":"UNTRUSTED","ſtate":"CLAIMED"`,1), "noncanonical JSON plan key"},
  {"escaped Unicode simple-fold alias", strings.Replace(base, `"source_issue":43`, `"\u017Fource_issue":43`,1), "noncanonical JSON plan key"},
  {"unknown input", strings.Replace(base, `"schema":`, `"unknown_plan_property":true,"schema":`,1), "unknown field"},
  {"wrong top-level type", `[]`, "plan must be a JSON object"},
  {"excessive size", strings.Repeat(" ",32769)+base, "plan exceeds maximum size"},
 }
 for _,tc:=range cases{
  t.Run(tc.name,func(t *testing.T){
   if tc.raw==base {t.Fatal("synthetic negative fixture not distinct from baseline")}
   _,err:=parsePlan(strings.NewReader(tc.raw))
   if err==nil||!strings.Contains(err.Error(),tc.want) {t.Fatalf("expected bounded %q refusal; got: %v",tc.want,err)}
  })
 }
}


func TestPlanParseRejectsUnicodeFoldAcrossWireKeys(t *testing.T) {
 // Regression matrix across every current ASCII wire field containing 's'.
 // Go's encoding/json folds U+017F LONG S to ASCII s in struct field lookup.
 // Both a single alias and a conflicting alias preceding the original key
 // must fail at the top-level canonical key scanner, before typed decode.
 raw, err := json.Marshal(testPlan())
 if err != nil { t.Fatal(err) }
 base := string(raw)
 keys := []string{
  "schema", "state", "request_issue", "source_issue", "base_branch",
  "manifest_path", "manifest_blob", "max_heavyweight_guests", "consumer_capsules",
 }
 for _, key := range keys {
  marker := `"` + key + `":`
  alias := `"` + strings.Replace(key, "s", "ſ", 1) + `":`
  if marker == alias || !strings.Contains(base, marker) {
   t.Fatalf("invalid synthetic alias fixture for %s", key)
  }
  t.Run(key, func(t *testing.T) {
   variants := []string{
    strings.Replace(base, marker, alias, 1),
    strings.Replace(base, marker, alias + "null," + marker, 1),
   }
   for i, candidate := range variants {
    _, err := parsePlan(strings.NewReader(candidate))
    if err == nil || !strings.Contains(err.Error(), "noncanonical JSON plan key") {
     t.Fatalf("unicode key alias variant %d for %s was not refused: %v", i, key, err)
    }
   }
  })
 }
}
