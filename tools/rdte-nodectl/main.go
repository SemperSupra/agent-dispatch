// rdte-nodectl is a thin, bounded GitHub Actions node lifecycle adapter.
// GitHub owns native runs; Agent Dispatch and the private queue own admission.
// No arbitrary command execution, scheduler, claims, or success promotion occurs here.
package main

import (
 "bytes"
 "context"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "net/http"
 "net/url"
 "os"
 "regexp"
 "strconv"
 "strings"
 "time"
)

const (
 publicRepo = "SemperSupra/agent-dispatch"
 githubAPI = "https://api.github.com"
 maxReply = 1 << 20
)
var repoRE = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)
var hex40 = regexp.MustCompile(`^[0-9a-f]{40}$`)
var branchRE = regexp.MustCompile(`^rdte/[a-z0-9][a-z0-9._/-]{5,96}$`)
var workflowRE = regexp.MustCompile(`^\.github/workflows/qualify-[a-z0-9-]+-one-shot\.yml$`)

type Plan struct {
 Schema string `json:"schema"`
 State string `json:"state"`
 RequestIssue int `json:"request_issue"`
 SourceIssue int `json:"source_issue"`
 ClaimCommentID int64 `json:"claim_comment_id,omitempty"`
 Provider string `json:"provider"`
 PublicRepo string `json:"public_repo"`
 HeadBranch string `json:"head_branch"`
 HeadSHA string `json:"head_sha"`
 BaseBranch string `json:"base_branch"`
 Workflow string `json:"workflow"`
 ManifestPath string `json:"manifest_path"`
 ManifestBlob string `json:"manifest_blob"`
 Target string `json:"target"`
 Runtime string `json:"runtime"`
 MaxHeavyweightGuests int `json:"max_heavyweight_guests"`
 Attempt int `json:"attempt"`
 ConsumerCapsules []string `json:"consumer_capsules"`
 NoRetry bool `json:"no_retry"`
}
type Client struct { HTTP *http.Client; Base string; Token string; AuthorityRepo string; CoordinatorLogin string }
type Run struct {
 ID int64 `json:"id"`
 Path string `json:"path"`
 HeadSHA string `json:"head_sha"`
 HeadBranch string `json:"head_branch"`
 RunAttempt int `json:"run_attempt"`
 Status string `json:"status"`
 Conclusion *string `json:"conclusion"`
 HTMLURL string `json:"html_url"`
 Repository struct{FullName string `json:"full_name"`} `json:"repository"`
}
type ActionResult struct {
 Schema string `json:"schema"`
 State string `json:"state"`
 RunID int64 `json:"run_id,omitempty"`
 RequestIssue int `json:"request_issue"`
 SourceSHA string `json:"source_sha"`
 RunAttempt int `json:"run_attempt"`
 NativeStatus string `json:"native_status,omitempty"`
 NativeConclusion string `json:"native_conclusion,omitempty"`
 URL string `json:"url,omitempty"`
 Retirement string `json:"retirement"`
}
func client() Client {
 return Client{HTTP:&http.Client{Timeout:20*time.Second}, Base:githubAPI, Token:os.Getenv("GITHUB_TOKEN"), AuthorityRepo:os.Getenv("RDTE_AUTHORITY_REPO"), CoordinatorLogin:os.Getenv("RDTE_COORDINATOR_LOGIN")}
}
func (c Client) call(ctx context.Context, method, path string, input, output any) error {
 if !strings.HasPrefix(path,"/repos/") {return errors.New("unapproved API path")}
 if method!=http.MethodGet && (method!=http.MethodPost || path!="/repos/"+publicRepo+"/pulls") {
  return errors.New("unapproved API mutation path")
 }
 var body io.Reader
 if input!=nil {
  b,err:=json.Marshal(input);if err!=nil{return err}
  body=bytes.NewReader(b)
 }
 if method!="GET" && c.Token=="" {return errors.New("GITHUB_TOKEN with scoped write permission required")}
 req,err:=http.NewRequestWithContext(ctx,method,c.Base+path,body);if err!=nil{return err}
 req.Header.Set("Accept","application/vnd.github+json")
 req.Header.Set("X-GitHub-Api-Version","2022-11-28")
 if input!=nil {req.Header.Set("Content-Type","application/json")}
 if c.Token!="" {req.Header.Set("Authorization","Bearer "+c.Token)}
 resp,err:=c.HTTP.Do(req);if err!=nil{return err};defer resp.Body.Close()
 if resp.StatusCode<200||resp.StatusCode>=300{return apiResponseError(method,resp)}
 if output==nil{return nil}
 limited:=io.LimitReader(resp.Body,maxReply+1)
 b,err:=io.ReadAll(limited);if err!=nil{return err}
 if len(b)>maxReply{return errors.New("GitHub API result exceeds bounded size")}
 if err:=json.Unmarshal(b,output);err!=nil{return err}
 return nil
}

func apiResponseError(method string, response *http.Response) error {
	if method == http.MethodGet && (response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusTooManyRequests) {
		return fmt.Errorf("GitHub API HTTP %d for GET (read blocked; rate_limit_remaining=%s rate_limit_reset_unix=%s retry_after_seconds=%s)",
			response.StatusCode, decimalHeader(response.Header, "X-RateLimit-Remaining"),
			decimalHeader(response.Header, "X-RateLimit-Reset"), decimalHeader(response.Header, "Retry-After"))
	}
	return fmt.Errorf("GitHub API HTTP %d for %s (no mutation assumed; reconcile before retry)", response.StatusCode, method)
}

func decimalHeader(headers http.Header, name string) string {
	value := headers.Get(name)
	if len(value) > 12 {
		return "unknown"
	}
	number, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return "unknown"
	}
	return strconv.FormatUint(number, 10)
}

func parsePlan(r io.Reader) (Plan,error) {
 var p Plan
 d:=json.NewDecoder(io.LimitReader(r,32769))
 d.DisallowUnknownFields()
 if err:=d.Decode(&p);err!=nil{return p,err}
 var next any
 if err:=d.Decode(&next);err!=io.EOF{return p,errors.New("trailing or excessive plan bytes")}
 return p,validatePlan(p)
}
func loadPlan(file string)(Plan,error){
 f,err:=os.Open(file);if err!=nil{return Plan{},err};defer f.Close()
 return parsePlan(f)
}
func validatePlan(p Plan)error{
 if p.Schema!="rdte-ephemeral-node-claim/v1"||p.State!="CLAIMED"||p.Provider!="github-actions"{
  return errors.New("unadmitted schema, state, or provider")
 }
 if p.PublicRepo!=publicRepo||p.SourceIssue<1||p.RequestIssue<1||p.ClaimCommentID<1{
  return errors.New("unbound repository, issue or coordinator claim")
 }
 if !branchRE.MatchString(p.HeadBranch)||!branchRE.MatchString(p.BaseBranch)||
 !workflowRE.MatchString(p.Workflow)||!hex40.MatchString(p.HeadSHA)||!hex40.MatchString(p.ManifestBlob){
  return errors.New("untrusted workflow/source identity")
 }
 if !strings.HasPrefix(p.ManifestPath,"config/")||
 strings.Contains(p.ManifestPath,"..")||!strings.HasSuffix(p.ManifestPath,".json"){
  return errors.New("untrusted frozen manifest path")
 }
 if p.Target==""||p.Runtime==""||p.MaxHeavyweightGuests!=1||p.Attempt!=1||!p.NoRetry||len(p.ConsumerCapsules)!=0{
  return errors.New("unbounded, replayed or consumer-mutating claim")
 }
 return nil
}
func verifyClaim(ctx context.Context,c Client,p Plan)error{
 if !repoRE.MatchString(c.AuthorityRepo)||c.CoordinatorLogin=="" {return errors.New("configured authority repository and coordinator login are required")}
 var comment struct{
  Body string `json:"body"`
  CreatedAt string `json:"created_at"`
  UpdatedAt string `json:"updated_at"`
  User struct{Login string `json:"login"`} `json:"user"`
  IssueURL string `json:"issue_url"`
 }
 err:=c.call(ctx,"GET",fmt.Sprintf("/repos/%s/issues/comments/%d",c.AuthorityRepo,p.ClaimCommentID),nil,&comment)
 if err!=nil{return err}
 if comment.User.Login!=c.CoordinatorLogin||comment.CreatedAt==""||comment.CreatedAt!=comment.UpdatedAt ||comment.IssueURL!=fmt.Sprintf("https://api.github.com/repos/%s/issues/%d",c.AuthorityRepo,p.RequestIssue) {
  return errors.New("coordinator identity or original claim immutability not verified")
 }
 marker:="```json\n"
 a:=strings.Index(comment.Body,marker)
 if a<0{return errors.New("missing versioned coordinator claim")}
 rest:=comment.Body[a+len(marker):]
 z:=strings.Index(rest,"\n```")
 if z<0{return errors.New("unterminated coordinator claim")}
 expected:=p;expected.ClaimCommentID=0
 got,err:=parseClaimJSON(rest[:z]);if err!=nil{return err}
 if !claimsEqual(expected,got){return errors.New("coordinator claim mismatch")}
 var issue struct{
  Number int `json:"number"`
  State string `json:"state"`
 }
 err=c.call(ctx,"GET",fmt.Sprintf("/repos/%s/issues/%d",c.AuthorityRepo,p.RequestIssue),nil,&issue)
 if err!=nil{return err}
 if issue.Number!=p.RequestIssue||issue.State!="open"{return errors.New("request not open")}
 return nil
}
func parseClaimJSON(s string)(Plan,error){
 var p Plan
 d:=json.NewDecoder(strings.NewReader(s));d.DisallowUnknownFields()
 if err:=d.Decode(&p);err!=nil{return p,err}
 var extra any
 if err:=d.Decode(&extra);err!=io.EOF{return p,errors.New("trailing claim JSON")}
 return p,nil
}
func claimsEqual(a,b Plan)bool {
 // Compare the entire normalized claim, including ordered capsule list.
 aa,_:=json.Marshal(a);bb,_:=json.Marshal(b)
 return bytes.Equal(aa,bb)
}
func verifyBranch(ctx context.Context,c Client,p Plan)error{
 var b struct{Commit struct{SHA string `json:"sha"`} `json:"commit"`}
 e:=c.call(ctx,"GET","/repos/"+publicRepo+"/branches/"+url.PathEscape(p.HeadBranch),nil,&b)
 if e!=nil{return e}
 if b.Commit.SHA!=p.HeadSHA{return errors.New("branch tip changed since coordinator claim")}
 return nil
}
func start(ctx context.Context,c Client,p Plan,apply bool)(any,error){
 if err:=validatePlan(p);err!=nil{return nil,err}
 if err:=verifyClaim(ctx,c,p);err!=nil{return nil,err}
 if err:=verifyBranch(ctx,c,p);err!=nil{return nil,err}
 var prs []struct{Number int `json:"number"`}
 e:=c.call(ctx,"GET","/repos/"+publicRepo+"/pulls?state=all&head="+url.QueryEscape("SemperSupra:"+p.HeadBranch)+"&per_page=100",nil,&prs)
 if e!=nil{return nil,e}
 if len(prs)!=0{return nil,errors.New("branch already used for a PR: reconcile; never replay")}
 var runs struct{WorkflowRuns []Run `json:"workflow_runs"`}
 e=c.call(ctx,"GET","/repos/"+publicRepo+"/actions/runs?head_sha="+p.HeadSHA+"&per_page=100",nil,&runs)
 if e!=nil{return nil,e}
 for _,r:=range runs.WorkflowRuns {
  if r.Path==p.Workflow{return nil,errors.New("existing run identity: do not retry consumed one-shot")}
 }
 if !apply{
  return map[string]any{"schema":"rdte-node-operation/v1","state":"VERIFIED_CLAIM_DRY_RUN","request_issue":p.RequestIssue,"source_sha":p.HeadSHA,"retirement":"NOT_STARTED"},nil
 }
 if c.Token==""{return nil,errors.New("GITHUB_TOKEN required for new PR")}
 data:=map[string]any{
  "title":fmt.Sprintf("RDT&E bounded ephemeral node #%d",p.RequestIssue),
  "head":p.HeadBranch,"base":p.BaseBranch,"draft":true,
  "body":fmt.Sprintf("Frozen coordinator claim https://github.com/%s/issues/%d#issuecomment-%d\nWorkflow: %s\nHead: %s\nManifest: %s @ %s\nOne use only. No replay or automatic product acceptance.",c.AuthorityRepo,p.RequestIssue,p.ClaimCommentID,p.Workflow,p.HeadSHA,p.ManifestPath,p.ManifestBlob),
 }
 var pr struct{Number int `json:"number"`;URL string `json:"html_url"`}
 if err:=c.call(ctx,"POST","/repos/"+publicRepo+"/pulls",data,&pr);err!=nil{return nil,err}
 if pr.Number<1||pr.URL==""{return nil,errors.New("ambiguous create PR response; reconcile before retry")}
 return map[string]any{"schema":"rdte-node-operation/v1","state":"START_REQUESTED_RUN_NOT_YET_OBSERVED","request_issue":p.RequestIssue,"pr_number":pr.Number,"pr_url":pr.URL,"source_sha":p.HeadSHA,"retirement":"NOT_YET_APPLICABLE"},nil
}
func readRun(ctx context.Context,c Client,p Plan,id int64)(Run,error){
 var r Run
 if id<1{return r,errors.New("invalid run ID")}
 if err:=c.call(ctx,"GET",fmt.Sprintf("/repos/%s/actions/runs/%d",publicRepo,id),nil,&r);err!=nil{return r,err}
 if r.ID!=id||r.Repository.FullName!=publicRepo||r.HeadSHA!=p.HeadSHA||
 r.HeadBranch!=p.HeadBranch||r.Path!=p.Workflow||r.RunAttempt!=p.Attempt{
  return Run{},errors.New("native run identity mismatch; no action permitted")
 }
 valid:=map[string]bool{"requested":true,"queued":true,"pending":true,"waiting":true,"in_progress":true,"completed":true}
 if !valid[r.Status]{return Run{},errors.New("unrecognized native run state")}
 if r.Status!="completed"&&r.Conclusion!=nil{return Run{},errors.New("native status/conclusion conflict")}
 return r,nil
}
func observation(p Plan,r Run)ActionResult {
 state:="REQUESTED_OR_RUNNING_BOOT_UNVERIFIED"
 concl:="UNKNOWN"
 if r.Conclusion!=nil{concl=*r.Conclusion}
 if r.Status=="completed"{
  state="EXECUTOR_TERMINAL_EVIDENCE_UNVERIFIED"
  if concl=="cancelled"{state="CANCELLED_CLEANUP_UNVERIFIED"}
 }
 return ActionResult{Schema:"rdte-node-operation/v1",State:state,RunID:r.ID,RequestIssue:p.RequestIssue,SourceSHA:p.HeadSHA,RunAttempt:r.RunAttempt,NativeStatus:r.Status,NativeConclusion:concl,URL:r.HTMLURL,Retirement:"UNKNOWN_REQUIRES_INDEPENDENT_RECEIPT"}
}
func stop(ctx context.Context, c Client, p Plan, id int64, apply bool) (ActionResult, error) {
	if err := validatePlan(p); err != nil {
		return ActionResult{}, err
	}
	r, err := readRun(ctx, c, p, id)
	if err != nil {
		return ActionResult{}, err
	}
	out := observation(p, r)
	if r.Status == "completed" {
		out.State = "ALREADY_TERMINAL_NO_NEW_EFFECT"
		return out, nil
	}
	// GitHub's cancellation operation has no precondition for the observed attempt.
	if apply {
		return ActionResult{}, errors.New("active cancellation unavailable: provider cannot bind cancellation to the observed attempt")
	}
	out.State = "ACTIVE_CANCELLATION_UNAVAILABLE"
	return out, nil
}
func evidence(ctx context.Context, c Client, p Plan, id int64) (any, error) {
	r, err := readRun(ctx, c, p, id)
	if err != nil {
		return nil, err
	}
	var jobs struct {
		Jobs []struct {
			ID         int64   `json:"id"`
			RunID      int64   `json:"run_id"`
			RunAttempt int     `json:"run_attempt"`
			HeadSHA    string  `json:"head_sha"`
			Name       string  `json:"name"`
			Status     string  `json:"status"`
			Conclusion *string `json:"conclusion"`
			HTMLURL    string  `json:"html_url"`
		} `json:"jobs"`
	}
	jobsPath := fmt.Sprintf("/repos/%s/actions/runs/%d/attempts/%d/jobs?per_page=100", publicRepo, id, r.RunAttempt)
	if err := c.call(ctx, "GET", jobsPath, nil, &jobs); err != nil {
		return nil, err
	}
	for _, job := range jobs.Jobs {
		if job.ID < 1 || job.RunID != r.ID || job.RunAttempt != r.RunAttempt || job.HeadSHA != r.HeadSHA {
			return nil, errors.New("native job identity mismatch; evidence not emitted")
		}
	}
	var artifacts struct {
		Artifacts []struct {
			ID          int64  `json:"id"`
			Name        string `json:"name"`
			SizeInBytes int64  `json:"size_in_bytes"`
			Expired     bool   `json:"expired"`
			ExpiresAt   string `json:"expires_at"`
		} `json:"artifacts"`
	}
	artifactsPath := fmt.Sprintf("/repos/%s/actions/runs/%d/artifacts?per_page=100", publicRepo, id)
	if err := c.call(ctx, "GET", artifactsPath, nil, &artifacts); err != nil {
		return nil, err
	}
	return map[string]any{
		"schema": "rdte-node-evidence-index/v1", "native": observation(p, r),
		"jobs": jobs.Jobs, "artifacts": artifacts.Artifacts,
		"evidence_state": "METADATA_ONLY_UNVERIFIED", "artifact_attempt_binding": "RUN_SCOPED_UNVERIFIED",
		"retirement": "UNKNOWN_REQUIRES_INDEPENDENT_RECEIPT",
	}, nil
}
func emit(x any)error{e:=json.NewEncoder(os.Stdout);e.SetIndent("","  ");return e.Encode(x)}
func main(){
 if len(os.Args)<2{fmt.Fprintln(os.Stderr,"usage: rdte-nodectl describe|start|status|watch|stop|evidence");os.Exit(2)}
 if os.Args[1]=="describe"{
  _=emit(map[string]any{
   "schema":"rdte-ephemeral-node-toolbelt/v1","audiences":[]string{"human","automation","agent"},
   "commands":[]string{"start","status","watch","stop","evidence"},
   "provider":"github-actions","authority":"configured existing private Agent Dispatch authority and shared batch queue",
   "execution":"one-use, exact claimed PR-open workflow; central repository only",
   "write_permissions":"local GITHUB_TOKEN scoped pull_requests:write to start; private issues:read for claim",
   "limitations":[]string{"stop is read-only; active cancellation unavailable","no arbitrary guest exec","no cross-repository scheduler","no automatic product admission","terminal Actions != verified guest cleanup","live node exists only during owning GHA job"},
  });return
 }
 cmd:=os.Args[1]
 if cmd!="start"&&cmd!="status"&&cmd!="watch"&&cmd!="stop"&&cmd!="evidence"{
  fmt.Fprintln(os.Stderr,"unknown command");os.Exit(2)
 }
 flags:=flag.NewFlagSet(cmd,flag.ContinueOnError)
 file:=flags.String("plan","","frozen exact coordinator claim JSON with claim_comment_id")
 id:=flags.Int64("run-id",0,"native GitHub Actions run ID")
 apply:=flags.Bool("apply",false,"allow the authorized start mutation")
 flags.Bool("ack-ambiguous-retirement",false,"legacy option; stop is read-only")
 count:=flags.Int("count",6,"bounded observation count (1..30)")
 every:=flags.Int("every-seconds",10,"poll interval (5..120)")
 if err:=flags.Parse(os.Args[2:]);err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(2)}
 if flags.NArg()!=0||*file==""{fmt.Fprintln(os.Stderr,"--plan required and no positional arguments");os.Exit(2)}
 p,err:=loadPlan(*file);if err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(2)}
 if err=validatePlan(p);err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(2)}
 ctx:=context.Background();c:=client()
 var result any
 switch cmd {
 case "start":if *id!=0{err=errors.New("start does not take --run-id")}else{result,err=start(ctx,c,p,*apply)}
 case "status":
  var r Run;r,err=readRun(ctx,c,p,*id);if err==nil{result=observation(p,r)}
 case "watch":
  if *count<1||*count>30||*every<5||*every>120{err=errors.New("unbounded watch options");break}
  for i:=0;i<*count;i++{
   var r Run;r,err=readRun(ctx,c,p,*id);if err!=nil{break}
   if e:=emit(observation(p,r));e!=nil{err=e;break}
   if r.Status=="completed"{break}
   if i+1<*count{time.Sleep(time.Duration(*every)*time.Second)}
  }
  if err==nil{return}
 case "stop":result,err=stop(ctx,c,p,*id,*apply)
 case "evidence":result,err=evidence(ctx,c,p,*id)
 }
 if err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(2)}
 if err=emit(result);err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(2)}
}
