// Original public fictional tests; no private data, product code or credentials.
package corpusdoe

import (
 "crypto/sha256"
 "errors"
 "fmt"
 "math/rand"
 "os"
 "os/exec"
 "path/filepath"
 "sort"
 "strings"
 "syscall"
 "testing"
)

var errStaleGeneration = errors.New("stale generation")
var errBadGeneration = errors.New("invalid generation digest")

func fixtureDigest(s string) [32]byte { return sha256.Sum256([]byte(s)) }

// Model a single local POSIX publisher lock and expected-generation CAS.
// Staging files are never promoted by discovery; abandoned files are retained.
func fixturePublish(root, expected, next string, digest [32]byte) error {
 lock, err := os.OpenFile(filepath.Join(root,"publisher.lock"),os.O_CREATE|os.O_RDWR,0600)
 if err != nil { return err }; defer lock.Close()
 if err = syscall.Flock(int(lock.Fd()),syscall.LOCK_EX); err != nil { return err }
 defer syscall.Flock(int(lock.Fd()),syscall.LOCK_UN)
 old,err:=os.ReadFile(filepath.Join(root,"CURRENT"));if err!=nil{return err}
 if string(old)!=expected{return errStaleGeneration}
 // Generation names are fixed fixture tokens, never untrusted path inputs.
 raw,err:=os.ReadFile(filepath.Join(root,next+".ready"));if err!=nil{return err}
 if sha256.Sum256(raw)!=digest{return errBadGeneration}
 f,err:=os.CreateTemp(root,"pending-");if err!=nil{return err}
 if _,err=f.WriteString(next);err!=nil{f.Close();return err}
 if err=f.Sync();err!=nil{f.Close();return err};if err=f.Close();err!=nil{return err}
 if err=os.Rename(f.Name(),filepath.Join(root,"CURRENT"));err!=nil{return err}
 d,err:=os.Open(root);if err!=nil{return err};defer d.Close();return d.Sync()
}

func fixtureWrite(t *testing.T,root,name,body string){t.Helper();if err:=os.WriteFile(filepath.Join(root,name),[]byte(body),0600);err!=nil{t.Fatal(err)}}
func fixtureRead(t *testing.T,root,name string)string{t.Helper();b,err:=os.ReadFile(filepath.Join(root,name));if err!=nil{t.Fatal(err)};return string(b)}

func TestFictionalPublisherCrashOwner(t *testing.T){
 root:=os.Getenv("MAIL_FICTIONAL_CRASH_ROOT");if root==""{return}
 f,err:=os.OpenFile(filepath.Join(root,"publisher.lock"),os.O_CREATE|os.O_RDWR,0600);if err!=nil{os.Exit(71)}
 if syscall.Flock(int(f.Fd()),syscall.LOCK_EX)!=nil{os.Exit(72)}
 if os.WriteFile(filepath.Join(root,"pending-abandoned"),[]byte("g2"),0600)!=nil{os.Exit(74)}
 os.Exit(73) // actual child process exit while lock held
}

func TestFictionalPublisherRecovery(t *testing.T){
 t.Parallel()
 for trial:=0;trial<12;trial++{
  root:=t.TempDir();fixtureWrite(t,root,"CURRENT","g0");fixtureWrite(t,root,"g1.ready","fictional one");fixtureWrite(t,root,"g2.ready","fictional two")
  cmd:=exec.Command(os.Args[0],"-test.run=^TestFictionalPublisherCrashOwner$");cmd.Env=append(os.Environ(),"MAIL_FICTIONAL_CRASH_ROOT="+root)
  e,ok:=cmd.Run().(*exec.ExitError);if !ok||e.ExitCode()!=73{t.Fatalf("unexpected crash result: %v",e)}
  if fixtureRead(t,root,"CURRENT")!="g0"||fixtureRead(t,root,"pending-abandoned")!="g2"{t.Fatal("abandoned stage changed authority")}
  start:=make(chan struct{});done:=make(chan error,2)
  for _,v:=range []struct{name,body string}{{"g1","fictional one"},{"g2","fictional two"}}{
   go func(name,body string){<-start;done<-fixturePublish(root,"g0",name,fixtureDigest(body))}(v.name,v.body)
  };close(start)
  okCount,stale:=0,0;for i:=0;i<2;i++{err:=<-done;if err==nil{okCount++}else if errors.Is(err,errStaleGeneration){stale++}else{t.Fatal(err)}}
  if okCount!=1||stale!=1{t.Fatalf("CAS outcomes %d/%d",okCount,stale)}
  winner:=fixtureRead(t,root,"CURRENT");if winner!="g1"&&winner!="g2"{t.Fatal(winner)}
  fixtureWrite(t,root,"g3.ready","wrong body")
  if !errors.Is(fixturePublish(root,winner,"g3",fixtureDigest("admitted body")),errBadGeneration)||fixtureRead(t,root,"CURRENT")!=winner{t.Fatal("bad candidate published")}
  if fixtureRead(t,root,"pending-abandoned")!="g2"||fixtureRead(t,root,"g1.ready")!="fictional one"||fixtureRead(t,root,"g2.ready")!="fictional two"{t.Fatal("evidence removed")}
 }
 t.Log("12 child exits, 12 competing publisher pairs, 12 bad-digest refusals; abandoned stages and both candidate artifacts preserved")
}

type fictionalObservation struct { id,msg,event,body string; eventAt,seenAt int }
type fictionalReview struct { id,msg string; digest [32]byte; at int; allow bool }

// The event labels are independently specified fixture truth, not a classifier.
// The two deliberately unsafe comparator arms isolate review-time and binding defects.
func fictionalCredits(rows []fictionalObservation,reviews []fictionalReview,cut int,timeGate,exact,group bool)[]string{
 credited:=map[string]bool{}
 for _,row:=range rows{
  if row.eventAt>=cut||row.seenAt>cut{continue}
  newest:=-1;allowed,conflict:=false,false
  for _,r:=range reviews{
   if timeGate&&r.at>cut{continue}
   if exact {if r.id!=row.id||r.digest!=fixtureDigest(row.body){continue}} else if r.msg!=row.msg{continue}
   if r.at>newest{newest=r.at;allowed=r.allow;conflict=false}else if r.at==newest&&r.allow!=allowed{conflict=true}
  }
  if newest<0||!allowed||conflict{continue}
  key:=row.event;if !group{key+="/"+row.id};credited[key]=true
 }
 out:=make([]string,0,len(credited));for k:=range credited{out=append(out,k)};sort.Strings(out);return out
}

func TestFictionalReviewedReportFactorial(t *testing.T){
 t.Parallel()
 rows:=[]fictionalObservation{
  {"a1","m1","delivery1","Übergabe accepted",3,4},{"a2","m1","delivery1","Übergabe accepted",3,6},
  {"b1","m1","delivery2","ส่งมอบ another item",5,6},{"c1","m3","lateReview","fictional late review",6,7},
  {"d1","m1","unreviewed","FYI unrelated",5,6},{"e1","m5","lateObservation","fictional later arrival",3,11},
 }
 reviews:=[]fictionalReview{{"a1","m1",fixtureDigest(rows[0].body),7,true},{"a2","m1",fixtureDigest(rows[1].body),7,true},{"b1","m1",fixtureDigest(rows[2].body),7,true},{"c1","m3",fixtureDigest(rows[3].body),12,true},{"e1","m5",fixtureDigest(rows[5].body),8,true}}
 for _,seed:=range []int64{17,53,91}{
  rng:=rand.New(rand.NewSource(seed));rr:=append([]fictionalObservation(nil),rows...);rv:=append([]fictionalReview(nil),reviews...)
  rng.Shuffle(len(rr),func(i,j int){rr[i],rr[j]=rr[j],rr[i]});rng.Shuffle(len(rv),func(i,j int){rv[i],rv[j]=rv[j],rv[i]})
  for mask:=0;mask<8;mask++{
   timeGate,exact,group:=mask&1!=0,mask&2!=0,mask&4!=0
   got:=fictionalCredits(rr,rv,10,timeGate,exact,group)
   want:=2;if !group{want++};if !timeGate{want++};if !exact{want++}
   if len(got)!=want{t.Fatalf("seed %d mask %d got %v want %d",seed,mask,got,want)}
   joined:=strings.Join(got,",")
   if strings.Contains(joined,"lateReview")==timeGate||strings.Contains(joined,"unreviewed")==exact||strings.Contains(joined,"lateObservation"){t.Fatal(got)}
   if mask==7&&joined!="delivery1,delivery2"{t.Fatal(got)}
  }
 }
 // Distinct future-review, revocation, conflict, digest and period-boundary controls.
 row:=rows[0]; r:=reviews[0];count:=func(row fictionalObservation,rv []fictionalReview)int{return len(fictionalCredits([]fictionalObservation{row},rv,10,true,true,true))}
 rev:=r;rev.at=9;rev.allow=false;future:=rev;future.at=11;tie:=rev;tie.at=r.at
 wrong:=r;wrong.digest=fixtureDigest("altered");boundary:=row;boundary.eventAt=10
 checks:=[]bool{count(row,[]fictionalReview{r})==1,count(row,[]fictionalReview{r,rev})==0,count(row,[]fictionalReview{r,future})==1,count(row,[]fictionalReview{r,tie})==0,count(row,[]fictionalReview{tie,r})==0,count(row,[]fictionalReview{wrong})==0,count(boundary,[]fictionalReview{r})==0}
 for i,v:=range checks{if !v{t.Fatal(fmt.Sprintf("review control %d",i))}}
 t.Log("24 factorial trials, 7 review controls; fully gated arm produces 2 distinct reviewed deliveries, never future/unreviewed credit")
}
