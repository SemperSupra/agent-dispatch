package main

import (
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"strings"
	"sync"
	"testing"
)

const (
	testTag     = "ad-rdte-stock-t5-v1.2.3"
	testUpdated = "2026-12-12T10:20:30.472Z"
)

var testSource = strings.Repeat("a", 40)

func environment() map[string]string {
	return map[string]string{"GITHUB_REF_NAME": testTag, "GITHUB_RUN_ID": "100", "GITHUB_REF": "refs/tags/" + testTag,
		"GITHUB_REPOSITORY": repository, "GITHUB_ACTOR_ID": appActorID, "GITHUB_EVENT_NAME": "workflow_dispatch",
		"GITHUB_RUN_ATTEMPT": "1", "REVIEWED_RULESET_ID": "7", "REVIEWED_RULESET_UPDATED_AT": testUpdated,
		"GITHUB_SHA": testSource, "GITHUB_WORKFLOW_SHA": testSource}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type fixture struct {
	lock    sync.Mutex
	created map[string]bool
	posts   int
	reads   int
	fault   string
}

func refPayload(name, sha string) string {
	return `{"ref":"` + name + `","object":{"type":"commit","sha":"` + sha + `"}}`
}

func response(status int, content string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(content)), Header: make(http.Header)}
}

func (f *fixture) api(t *testing.T) githubAPI {
	t.Helper()
	f.created = make(map[string]bool)
	transport := transportFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Scheme != "https" || req.URL.Host != "api.github.com" ||
			req.Header.Get("Authorization") != "Bearer fixture" || req.Header.Get("X-GitHub-Api-Version") != "2026-03-10" {
			return nil, errors.New("test observed out-of-scope HTTP request")
		}
		path := strings.TrimPrefix(req.URL.Path, "/repos/"+repository)
		f.lock.Lock()
		defer f.lock.Unlock()
		if req.Method == http.MethodGet {
			f.reads++
			switch path {
			case "/git/ref/tags/ad-rdte-consumed/" + testSource + "-canary":
				if f.fault == "missing" {
					return response(404, ""), nil
				}
				return response(200, refPayload(claimPrefix+testSource+"-canary", testSource)), nil
			case "/actions/runs/99":
				run := map[string]any{"id": 99, "run_attempt": 1, "head_branch": testTag, "head_sha": testSource, "event": "workflow_dispatch", "status": "completed", "conclusion": "success", "display_title": "TrueNAS stock T5 canary " + testTag, "path": ".github/workflows/truenas-stock-t5-governed.yml", "actor": map[string]int{"id": 324390518}, "repository": map[string]string{"full_name": repository}}
				if _, ok := run[f.fault]; ok {
					run[f.fault] = nil
				}
				body, _ := json.Marshal(run)
				return response(200, string(body)), nil
			case "/rulesets/7":
				updated, bypass, exclude := "2026-12-12T11:20:30.472+01:00", "", "[]"
				switch f.fault {
				case "drift":
					updated = "2026-12-12T11:20:30.473+01:00"
				case "bypass":
					bypass = `,"bypass_actors":[{"actor_id":1}]`
				case "null-bypass":
					bypass = `,"bypass_actors":null`
				case "exclude":
					exclude = `["refs/tags/"]`
				}
				return response(200, `{"id":7,"name":"`+rulesetName+`","target":"tag","source_type":"Repository","source":"`+repository+
					`","enforcement":"active","updated_at":"`+updated+`","conditions":{"ref_name":{"include":["refs/tags/ad-rdte-stock-t5-v*","`+
					claimPrefix+`*"],"exclude":`+exclude+`}},"rules":[{"type":"update"},{"type":"deletion"}]`+bypass+`}`), nil
			case "/git/ref/tags/" + testTag:
				sha := testSource
				if f.fault == "tag-drift" {
					sha = strings.Repeat("d", 40)
				}
				return response(200, refPayload("refs/tags/"+testTag, sha)), nil
			case "/git/ref/heads/" + testTag:
				if f.fault == "branch" {
					return response(200, "{}"), nil
				}
				return response(404, ""), nil
			}
		}
		if path != "/git/refs" || req.Method != http.MethodPost {
			return nil, errors.New("test observed an unexpected endpoint")
		}
		f.posts++
		var payload map[string]string
		if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
			return nil, err
		}
		ref := payload["ref"]
		if len(payload) != 2 || payload["sha"] != testSource ||
			(ref != claimPrefix+testSource+"-canary" && ref != claimPrefix+testSource+"-guest") {
			return nil, errors.New("test observed an unexpected mutation payload")
		}
		if f.created[ref] {
			return response(422, ""), nil
		}
		f.created[ref] = true
		if f.fault == "lost" {
			return nil, errors.New("test dropped response after claim")
		}
		if f.fault == "bad-ack" {
			return response(201, refPayload(ref, strings.Repeat("b", 40))), nil
		}
		if f.fault == "redirect" {
			resp := response(307, "")
			resp.Header.Set("Location", "https://example.invalid/foreign")
			return resp, nil
		}
		return response(201, refPayload(ref, testSource)), nil
	})
	return githubAPI{client: &http.Client{Transport: transport}, token: "fixture"}
}

func envReader(env map[string]string) func(string) string {
	return func(key string) string { return env[key] }
}

func TestExactStageProducesExistingReceiptSchema(t *testing.T) {
	f := &fixture{}
	receipt, err := reserve(f.api(t), envReader(environment()), "canary", testSource)
	expected := reservation{Schema: "truenas-stock-t5-reservation/v1", Mode: "canary", RunID: 100, Attempt: 1,
		SourceSHA: testSource, Tag: testTag, ClaimRef: claimPrefix + testSource + "-canary", RulesetID: 7}
	if err != nil || receipt != expected || f.posts != 1 {
		t.Fatalf("reservation drift: %#v %v (POSTs: %d)", receipt, err, f.posts)
	}
}

func TestGuestWithoutCanaryDoesNotContactGitHub(t *testing.T) {
	f := &fixture{}
	if _, err := reserve(f.api(t), envReader(environment()), "guest", testSource); err == nil || f.reads != 0 || f.posts != 0 {
		t.Fatalf("guest mode reached provider: %v", err)
	}
}

func TestInvalidOrUnboundIdentityDoesNotContactGitHub(t *testing.T) {
	for _, field := range []string{"GITHUB_REPOSITORY", "GITHUB_ACTOR_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_REF",
		"GITHUB_EVENT_NAME", "GITHUB_SHA", "GITHUB_WORKFLOW_SHA", "REVIEWED_RULESET_ID", "REVIEWED_RULESET_UPDATED_AT"} {
		t.Run(field, func(t *testing.T) {
			f := &fixture{}
			env := environment()
			env[field] = "foreign"
			_, err := reserve(f.api(t), envReader(env), "canary", testSource)
			if err == nil || f.reads != 0 || f.posts != 0 {
				t.Fatalf("unbound identity reached provider: %v", err)
			}
		})
	}
}

func TestProviderDriftDoesNotCreateClaim(t *testing.T) {
	for _, fault := range []string{"drift", "bypass", "null-bypass", "exclude", "tag-drift", "branch"} {
		t.Run(fault, func(t *testing.T) {
			f := &fixture{fault: fault}
			_, err := reserve(f.api(t), envReader(environment()), "canary", testSource)
			if err == nil || f.posts != 0 {
				t.Fatalf("ineligible canary reached POST: %v", err)
			}
		})
	}
}

func TestCompetingRunsRequireAtomicCreate(t *testing.T) {
	for _, mode := range []string{"canary", "guest"} {
		t.Run(mode, func(t *testing.T) {
			f := &fixture{}
			api := f.api(t)
			env := stageEnvironment(mode)
			second := maps.Clone(env)
			second["GITHUB_RUN_ID"] = "101"
			results := make(chan error, 2)
			for _, scope := range []map[string]string{env, second} {
				go func() {
					_, err := reserve(api, envReader(scope), mode, testSource)
					results <- err
				}()
			}
			first, other := <-results, <-results
			if (first == nil) == (other == nil) || len(f.created) != 1 || !f.created[claimPrefix+testSource+"-"+mode] || f.posts != 2 {
				t.Fatalf("atomic native create did not select one winner: %v %v", first, other)
			}
		})
	}
}

func TestAmbiguousAcknowledgementAndRedirectNeverRetry(t *testing.T) {
	for _, mode := range []string{"canary", "guest"} {
		t.Run(mode, func(t *testing.T) {
			for _, fault := range []string{"lost", "bad-ack", "redirect"} {
				t.Run(fault, func(t *testing.T) {
					f := &fixture{fault: fault}
					_, err := reserve(f.api(t), envReader(stageEnvironment(mode)), mode, testSource)
					if err == nil || f.posts != 1 || len(f.created) != 1 || !f.created[claimPrefix+testSource+"-"+mode] {
						t.Fatalf("ambiguous outcome did not stop after one POST: %v", err)
					}
					if fault == "redirect" && !strings.Contains(err.Error(), "GitHub returned 307") {
						t.Fatalf("the native redirect was followed: %v", err)
					}
				})
			}
		})
	}
}

func TestGuestBinding(t *testing.T) {
	e := environment()
	e["CANARY_RUN_ID"] = "99"
	for _, fault := range []string{"missing", "id", "run_attempt", "head_branch", "head_sha", "event", "status", "conclusion", "display_title", "path", "actor", "repository", "drift", "branch", "tag-drift"} {
		t.Run(fault, func(t *testing.T) {
			f := &fixture{fault: fault}
			if _, err := reserve(f.api(t), envReader(e), "guest", testSource); err == nil || f.posts != 0 {
				t.Fatal("unbound guest claim")
			}
		})
	}
	f := &fixture{}
	api := f.api(t)
	r, err := reserve(api, envReader(e), "guest", testSource)
	if err != nil || r.ClaimRef != claimPrefix+testSource+"-guest" || r.GuestLaunched || r.Mode != "guest" {
		t.Fatal(r, err)
	}
	if _, err = reserve(api, envReader(e), "guest", testSource); err == nil {
		t.Fatal("duplicate guest")
	}
	for _, id := range []string{"100", "0", "01", "invalid"} {
		e["CANARY_RUN_ID"] = id
		f := &fixture{}
		if _, err = reserve(f.api(t), envReader(e), "guest", testSource); err == nil || f.reads != 0 || f.posts != 0 {
			t.Fatal("bad prior run ID")
		}
	}
}

func stageEnvironment(mode string) map[string]string {
	env := environment()
	if mode == "guest" {
		env["CANARY_RUN_ID"] = "99"
	}
	return env
}
