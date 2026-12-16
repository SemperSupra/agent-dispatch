// truenas-stock-t5-gate reserves one protected public stock T5 stage.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"time"
)

const (
	repository  = "SemperSupra/agent-dispatch"
	appActorID  = "324390518"
	rulesetName = "agent-dispatch-rdte-one-use-tags"
	claimPrefix = "refs/tags/ad-rdte-consumed/"
	maxReply    = 1 << 20
)

var (
	executorTagPattern = regexp.MustCompile(`^ad-rdte-stock-t5-v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)
	positiveDecimal    = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
	commitSHA          = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

type githubAPI struct {
	client *http.Client
	token  string
}

func (a githubAPI) call(method, route string, expected int, input, output any) error {
	var body io.Reader
	if input != nil {
		raw, err := json.Marshal(input)
		if err != nil {
			return errors.New("could not encode the fixed native request")
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, "https://api.github.com/repos/"+repository+route, body)
	if err != nil {
		return errors.New("could not construct the fixed native request")
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "agent-dispatch-rdte")
	req.Header.Set("X-GitHub-Api-Version", "2026-03-10")
	if input != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := *a.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return errors.New("GitHub response unavailable; reconcile any possible claim")
	}
	defer resp.Body.Close()
	if resp.StatusCode != expected {
		return fmt.Errorf("GitHub returned %d instead of %d; reconcile any possible claim", resp.StatusCode, expected)
	}
	if output == nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil || len(raw) > maxReply || json.Unmarshal(raw, output) != nil {
		return errors.New("invalid provider response; reconcile any possible claim")
	}
	return nil
}

type protectedRef struct {
	Ref    string `json:"ref"`
	Object struct {
		Type string `json:"type"`
		SHA  string `json:"sha"`
	} `json:"object"`
}

func (r protectedRef) matches(name, source string) bool {
	return r.Ref == name && r.Object.Type == "commit" && r.Object.SHA == source
}

func verifyTagProtection(api githubAPI, reviewedID, reviewedUpdatedAt string) (uint64, error) {
	// The reviewed workflow binds the full ruleset read by the owner. GitHub
	// may hide bypass_actors from the workflow token.
	reviewedAt, err := time.Parse(time.RFC3339Nano, reviewedUpdatedAt)
	if !positiveDecimal.MatchString(reviewedID) || err != nil || reviewedAt.UTC().Format(time.RFC3339Nano) != reviewedUpdatedAt {
		return 0, errors.New("owner-reviewed tag ruleset identity and revision are unbound")
	}
	rulesetID, err := strconv.ParseUint(reviewedID, 10, 64)
	if err != nil {
		return 0, errors.New("invalid reviewed tag ruleset identity")
	}
	var ruleset struct {
		ID          uint64          `json:"id"`
		Name        string          `json:"name"`
		Target      string          `json:"target"`
		Enforcement string          `json:"enforcement"`
		UpdatedAt   time.Time       `json:"updated_at"`
		SourceType  string          `json:"source_type"`
		Source      string          `json:"source"`
		Bypass      json.RawMessage `json:"bypass_actors"`
		Conditions  map[string]struct {
			Include []string `json:"include"`
			Exclude []string `json:"exclude"`
		} `json:"conditions"`
		Rules []struct {
			Type string `json:"type"`
		} `json:"rules"`
	}
	if err := api.call(http.MethodGet, "/rulesets/"+reviewedID, http.StatusOK, nil, &ruleset); err != nil {
		return 0, err
	}
	var bypass []json.RawMessage
	if len(ruleset.Bypass) != 0 && (json.Unmarshal(ruleset.Bypass, &bypass) != nil || bypass == nil || len(bypass) != 0) {
		return 0, errors.New("the reviewed tag ruleset has an unexpected bypass policy")
	}
	condition := ruleset.Conditions["ref_name"]
	slices.Sort(condition.Include)
	ruleTypes := make([]string, 0, len(ruleset.Rules))
	for _, rule := range ruleset.Rules {
		ruleTypes = append(ruleTypes, rule.Type)
	}
	slices.Sort(ruleTypes)
	if ruleset.ID != rulesetID || ruleset.Name != rulesetName || ruleset.Target != "tag" || ruleset.Enforcement != "active" ||
		!ruleset.UpdatedAt.Equal(reviewedAt) || ruleset.SourceType != "Repository" || ruleset.Source != repository ||
		len(ruleset.Conditions) != 1 || !slices.Equal(condition.Include, []string{claimPrefix + "*", "refs/tags/ad-rdte-stock-t5-v*"}) ||
		condition.Exclude == nil || len(condition.Exclude) != 0 || !slices.Equal(ruleTypes, []string{"deletion", "update"}) {
		return 0, errors.New("tag ruleset does not prevent update and deletion for both protected prefixes")
	}
	return rulesetID, nil
}

type reservation struct {
	Schema        string `json:"schema"`
	Mode          string `json:"mode"`
	RunID         uint64 `json:"run_id"`
	Attempt       int    `json:"attempt"`
	SourceSHA     string `json:"source_sha"`
	Tag           string `json:"tag"`
	ClaimRef      string `json:"claim_ref"`
	RulesetID     uint64 `json:"ruleset_id"`
	GuestLaunched bool   `json:"guest_launched"`
}

func reserve(api githubAPI, env func(string) string, mode, source string) (reservation, error) {
	tag, currentRun := env("GITHUB_REF_NAME"), env("GITHUB_RUN_ID")
	prior := env("CANARY_RUN_ID")
	if !((mode == "canary" && prior == "") || (mode == "guest" && positiveDecimal.MatchString(prior) && prior != currentRun)) || !executorTagPattern.MatchString(tag) ||
		!positiveDecimal.MatchString(currentRun) || !commitSHA.MatchString(source) ||
		env("GITHUB_REPOSITORY") != repository || env("GITHUB_ACTOR_ID") != appActorID ||
		env("GITHUB_EVENT_NAME") != "workflow_dispatch" || env("GITHUB_RUN_ATTEMPT") != "1" ||
		env("GITHUB_REF") != "refs/tags/"+tag || env("GITHUB_SHA") != source || env("GITHUB_WORKFLOW_SHA") != source {
		return reservation{}, errors.New("workflow identity is outside the protected stock T5 envelope")
	}
	runID, err := strconv.ParseUint(currentRun, 10, 64)
	if err != nil {
		return reservation{}, errors.New("invalid native run ID")
	}
	rulesetID, err := verifyTagProtection(api, env("REVIEWED_RULESET_ID"), env("REVIEWED_RULESET_UPDATED_AT"))
	if err != nil {
		return reservation{}, err
	}
	var nativeTag protectedRef
	if err := api.call(http.MethodGet, "/git/ref/tags/"+tag, http.StatusOK, nil, &nativeTag); err != nil {
		return reservation{}, err
	}
	if !nativeTag.matches("refs/tags/"+tag, source) {
		return reservation{}, errors.New("the exact lightweight tag does not match the reviewed workflow source")
	}
	if err := api.call(http.MethodGet, "/git/ref/heads/"+tag, http.StatusNotFound, nil, nil); err != nil {
		return reservation{}, err
	}
	if mode == "guest" {
		if err := verifyCanary(api, prior, tag, source); err != nil {
			return reservation{}, err
		}
	}
	claim := claimPrefix + source + "-" + mode
	var marker protectedRef
	// Creation is the only mutation. Do not retry on a missed acknowledgement.
	input := map[string]string{"ref": claim, "sha": source}
	if err := api.call(http.MethodPost, "/git/refs", http.StatusCreated, input, &marker); err != nil {
		return reservation{}, err
	}
	if !marker.matches(claim, source) {
		return reservation{}, errors.New("claim acknowledgement did not match; reconcile before continuation")
	}
	return reservation{Schema: "truenas-stock-t5-reservation/v1", Mode: mode, RunID: runID, Attempt: 1,
		SourceSHA: source, Tag: tag, ClaimRef: claim, RulesetID: rulesetID, GuestLaunched: false}, nil
}

func main() {
	mode := flag.String("mode", "", "reservation stage: canary or guest")
	source := flag.String("source-sha", "", "exact reviewed workflow source SHA")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected positional argument")
		os.Exit(2)
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		fmt.Fprintln(os.Stderr, "the run-scoped GitHub token is missing")
		os.Exit(2)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	result, err := reserve(githubAPI{client: client, token: token}, os.Getenv, *mode, *source)
	if err == nil {
		err = json.NewEncoder(os.Stdout).Encode(result)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

// Require both the source claim and the completed native run before a guest claim.
func verifyCanary(api githubAPI, prior, tag, source string) error {
	var marker protectedRef
	if err := api.call(http.MethodGet, "/git/ref/tags/ad-rdte-consumed/"+source+"-canary", http.StatusOK, nil, &marker); err != nil {
		return err
	}
	if !marker.matches(claimPrefix+source+"-canary", source) {
		return errors.New("canary claim mismatch")
	}
	var run struct {
		ID                              uint64
		RunAttempt                      int    `json:"run_attempt"`
		HeadBranch                      string `json:"head_branch"`
		HeadSHA                         string `json:"head_sha"`
		DisplayTitle                    string `json:"display_title"`
		Event, Path, Status, Conclusion string
		Actor                           struct{ ID uint64 }
		Repository                      struct {
			FullName string `json:"full_name"`
		}
	}
	if err := api.call(http.MethodGet, "/actions/runs/"+prior, http.StatusOK, nil, &run); err != nil {
		return err
	}
	if strconv.FormatUint(run.ID, 10) != prior || run.RunAttempt != 1 || run.HeadBranch != tag || run.HeadSHA != source ||
		run.DisplayTitle != "TrueNAS stock T5 canary "+tag || run.Event != "workflow_dispatch" ||
		run.Path != ".github/workflows/truenas-stock-t5-governed.yml" || run.Status != "completed" || run.Conclusion != "success" ||
		strconv.FormatUint(run.Actor.ID, 10) != appActorID || run.Repository.FullName != repository {
		return errors.New("matching successful first-attempt canary required")
	}
	return nil
}
