// Original bounded experiment; upstream public fictional EML fixtures are
// distributed under their retained Apache-2.0 LICENSE and NOTICE.
// No network, credentials, real mail, model or native PST claim.
package corpusdoe

import (
 "crypto/sha1"
 "encoding/hex"
 "encoding/json"
 _ "embed"
 "fmt"
 "io"
 "math/rand"
 "mime"
 "mime/quotedprintable"
 "net/mail"
 "strings"
 "testing"
)

//go:embed fixtures.json
var fixtureBytes []byte

type source struct {
 Path, Tenant, Subject, Blob, Raw string
 Queries []string
}
type fixture struct {
 Schema, Upstream, Commit, License string
 Records []source
}
type document struct { Source source; Encoded, Decoded string }

func load(t *testing.T) []document {
 t.Helper()
 var f fixture
 if err := json.Unmarshal(fixtureBytes,&f); err != nil { t.Fatal(err) }
 if f.Schema != "public-mail-corpus-donor-sample/v1" || f.Upstream != "peterzat/OrgSmith" || f.Commit != "744091396941fa1593af6b0b86b747786896fd42" || f.License != "Apache-2.0" || len(f.Records)!=3 { t.Fatal("fixture identity") }
 docs := make([]document,0,len(f.Records))
 ids := map[string]bool{}
 for _, s := range f.Records {
  if len(s.Raw)>4096 || len(s.Queries)!=2 || ids[s.Blob] {t.Fatal("fixture bound/identity")}
  ids[s.Blob]=true
  // Git SHA-1 is used only to compare exact public upstream blob identity.
  digest:=sha1.Sum([]byte(fmt.Sprintf("blob %d\x00%s",len(s.Raw),s.Raw)))
  if hex.EncodeToString(digest[:])!=s.Blob {t.Fatalf("public donor byte mismatch: %s",s.Path)}
  m,err:=mail.ReadMessage(strings.NewReader(s.Raw));if err!=nil{t.Fatal(err)}
  if m.Header.Get("Subject")!=s.Subject || m.Header.Get("X-OrgSmith-Synthetic")!="true" || m.Header.Get("Message-ID")=="" || m.Header.Get("Content-Transfer-Encoding")!="quoted-printable" {t.Fatal("message header mismatch")}
  if _,err:=m.Header.Date();err!=nil{t.Fatal(err)}
  typ, params, err:=mime.ParseMediaType(m.Header.Get("Content-Type"))
  if err!=nil||typ!="text/plain"||params["charset"]!="utf-8"{t.Fatal("content type")}
  raw,err:=io.ReadAll(io.LimitReader(m.Body,4097));if err!=nil||len(raw)>4096{t.Fatal("body bound")}
  decoded,err:=io.ReadAll(quotedprintable.NewReader(strings.NewReader(string(raw))));if err!=nil{t.Fatal(err)}
  docs=append(docs,document{s,string(raw),string(decoded)})
 }
 return docs
}

type hit struct{ Blob string; Begin,End int; Quote string }
func find(docs []document,tenant,query,mode string) []hit {
 out:=[]hit{}
 for _,d:=range docs{
  if d.Source.Tenant!=tenant{continue}
  body:=d.Encoded
  if mode=="decoded"{body=d.Decoded}
  if i:=strings.Index(body,query);i>=0{
   out=append(out,hit{d.Source.Blob,i,i+len(query),query})
  }
 }
 return out
}

func TestPublicDonorPairedRepresentationDOE(t *testing.T){
 docs:=load(t)
 for _,seed:=range []int64{19,42,73}{
  shuffled:=append([]document(nil),docs...)
  rand.New(rand.NewSource(seed)).Shuffle(len(shuffled),func(i,j int){shuffled[i],shuffled[j]=shuffled[j],shuffled[i]})
  for _,mode:=range []string{"encoded","decoded"}{
   count:=0
   for _,d:=range docs{
    for _,q:=range d.Source.Queries{
     found:=find(shuffled,d.Source.Tenant,q,mode)
     if len(found)>1{t.Fatal("duplicate/foreign occurrence")}
     if len(found)==0{continue}
     count++
     h:=found[0];body:=d.Encoded;if mode=="decoded"{body=d.Decoded}
     if h.Blob!=d.Source.Blob||h.Begin<0||h.End>len(body)||body[h.Begin:h.End]!=h.Quote{t.Fatal("bad source citation")}
    }
   }
   want:=3;if mode=="decoded"{want=6}
   if count!=want{t.Fatalf("seed %d mode %s hits %d != %d",seed,mode,count,want)}
   if len(find(shuffled,"unadmitted","side entrance",mode))!=0 || len(find(shuffled,"a","side entrance",mode))!=0 || len(find(shuffled,"a","absent-qzxv",mode))!=0{t.Fatal("scope or no-answer violation")}
   t.Logf("seed=%d mode=%s positives=%d/6; cross-domain/no-answer=PASS",seed,mode,count)
  }
 }
}

func TestDecodedMultilingualControl(t *testing.T){
 // Independently authored byte-encoding control, not an OrgSmith language claim.
 for _,body:=range []string{"Fictional handover approved.","Fiktive Übergabe bestätigt.","โครงการสมมติส่งมอบแล้ว"}{
  var encoded strings.Builder
  w:=quotedprintable.NewWriter(&encoded)
  if _,err:=w.Write([]byte(body));err!=nil{t.Fatal(err)}
  if err:=w.Close();err!=nil{t.Fatal(err)}
  read,err:=io.ReadAll(quotedprintable.NewReader(strings.NewReader(encoded.String())))
  if err!=nil||string(read)!=body{t.Fatal("multilingual byte roundtrip")}
 }
}
