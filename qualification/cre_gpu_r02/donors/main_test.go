package main

import (
 "bytes"
 "strings"
 "testing"
)
func TestGitBlobRoundTripAndAdversarial(t *testing.T){
 raw:=[]byte("test-gpu-donor-fixture\nGMMU FIFO\n");s:=Source{Name:"synthetic",GitBlobSHA1:blobID(raw),Anchors:[]string{"GMMU", "FIFO"}}
 e,err:=verify(s,raw);if err!=nil || !e.Verified || e.FunctionalEmulationProven {t.Fatalf("valid synthetic source: %+v %v",e,err)}
 if _,err:=verify(s,append(bytes.Clone(raw),'x'));err==nil{t.Fatal("wrong source bytes accepted")}
 bad:=s;bad.GitBlobSHA1=strings.Repeat("0",40);if _,err:=verify(bad,raw);err==nil{t.Fatal("wrong exact blob admitted")}
 missing:=s;missing.Anchors=[]string{"NOPE"};if _,err:=verify(missing,raw);err==nil{t.Fatal("missing semantics marker admitted")}
 if _,err:=verify(s,nil);err==nil{t.Fatal("empty source accepted")}
}
func TestAllSourcesPinnedAndScoped(t *testing.T){
 if len(sources)!=9{t.Fatalf("expected 9 curated source anchors, got %d",len(sources))}
 seen:=map[string]bool{}
 for _,s:=range sources{
  if len(s.Revision)!=40 || len(s.GitBlobSHA1)!=40 || len(s.Anchors)==0 || s.LicenseRisk=="" {t.Fatalf("unqualified selector: %+v",s)}
  k:=s.Repository+"@"+s.Revision+":"+s.Path;if seen[k]{t.Fatal("duplicate source selector",k)};seen[k]=true
 }
}