// Source-specific qualification over a bounded public fictional donor sample.
// No external execution, real mailbox, model, or PST reader is involved.
package corpusdoe

import (
 "archive/zip"
 "bytes"
 "crypto/sha1"
 "crypto/sha256"
 "encoding/base64"
 "encoding/hex"
 "encoding/json"
 _ "embed"
 "encoding/xml"
 "fmt"
 "io"
 "mime"
 "mime/multipart"
 "mime/quotedprintable"
 "net/mail"
 "path/filepath"
 "strings"
 "testing"
)

//go:embed orgsmith_thread_projection.json
var threadFixture []byte

type threadRecord struct { Path, Blob, Raw string }
type threadTask struct { ID, Query string; Required, Acceptable []string }
type threadCluster struct { Canonical string; Members []struct{ Path, Basis string } }
type threadFile struct { Path, Blob, Base64 string }
type threadCorpus struct {
 Schema, Upstream, Commit string
 Records []threadRecord
 Task threadTask
 Clusters []threadCluster
 Attachment threadFile
}
type messageObservation struct { Path, Blob, ID, Parent, Body string; Attachments map[string][]byte }

func gitBlobID(b []byte) string {
 h:=sha1.New()
 fmt.Fprintf(h,"blob %d\x00",len(b))
 h.Write(b)
 return hex.EncodeToString(h.Sum(nil))
}
func boundedRead(r io.Reader, n int64) ([]byte,error) {
 b,e:=io.ReadAll(io.LimitReader(r,n+1))
 if e!=nil{return nil,e}
 if int64(len(b))>n{return nil,fmt.Errorf("read bound exceeded")}
 return b,nil
}
func decodePart(r io.Reader, enc string) ([]byte,error) {
 switch strings.ToLower(strings.TrimSpace(enc)){
 case "","7bit","8bit","binary":
 case "quoted-printable": r=quotedprintable.NewReader(r)
 case "base64": r=base64.NewDecoder(base64.StdEncoding,r)
 default:return nil,fmt.Errorf("unsupported transfer encoding %q",enc)
 }
 return boundedRead(r,256*1024)
}
func loadThread(t *testing.T) threadCorpus {
 t.Helper()
 var f threadCorpus
 if e:=json.Unmarshal(threadFixture,&f);e!=nil{t.Fatal(e)}
 if f.Schema!="public-orgsmith-thread-projection/v1"||f.Upstream!="peterzat/OrgSmith"||f.Commit!="744091396941fa1593af6b0b86b747786896fd42"||len(f.Records)!=9||len(f.Clusters)!=2{t.Fatal("fixture contract")}
 return f
}
func parseThreadRecord(t *testing.T,r threadRecord) messageObservation {
 t.Helper()
 if gitBlobID([]byte(r.Raw))!=r.Blob{t.Fatal("source blob mismatch",r.Path)}
 m,e:=mail.ReadMessage(strings.NewReader(r.Raw));if e!=nil{t.Fatal(e)}
 if m.Header.Get("X-OrgSmith-Synthetic")!="true"||m.Header.Get("Message-ID")==""{t.Fatal("source marker or identity")}
 if _,e=m.Header.Date();e!=nil{t.Fatal(e)}
 o:=messageObservation{Path:r.Path,Blob:r.Blob,ID:m.Header.Get("Message-ID"),Parent:m.Header.Get("In-Reply-To"),Attachments:map[string][]byte{}}
 typ,p,e:=mime.ParseMediaType(m.Header.Get("Content-Type"));if e!=nil{t.Fatal(e)}
 if typ=="text/plain"{
  b,e:=decodePart(m.Body,m.Header.Get("Content-Transfer-Encoding"));if e!=nil{t.Fatal(e)};o.Body=string(b)
 }else if typ=="multipart/mixed"{
  rd:=multipart.NewReader(m.Body,p["boundary"])
  for count:=0;;count++{
   if count>8{t.Fatal("part bound")}
   part,e:=rd.NextRawPart();if e==io.EOF{break};if e!=nil{t.Fatal(e)}
   b,e:=decodePart(part,part.Header.Get("Content-Transfer-Encoding"));if e!=nil{t.Fatal(e)}
   part.Close()
   pt,_,e:=mime.ParseMediaType(part.Header.Get("Content-Type"));if e!=nil{t.Fatal(e)}
   if n:=part.FileName();n!=""{if _,ok:=o.Attachments[n];ok{t.Fatal("duplicate attachment name in sample")};o.Attachments[n]=b
   }else if pt=="text/plain"{if o.Body!=""{t.Fatal("multiple body parts")};o.Body=string(b)
   }else{t.Fatal("unhandled MIME part")}
  }
 }else{t.Fatal("unsupported top-level MIME type",typ)}
 if strings.TrimSpace(o.Body)==""{t.Fatal("empty body")}
 return o
}
func TestOrgSmithOccurrenceAndReplyDOE(t *testing.T){
 f:=loadThread(t)
 byPath:=map[string]messageObservation{}
 byID:=map[string][]messageObservation{}
 byBlob:=map[string]bool{}
 for _,r:=range f.Records{
  if _,ok:=byPath[r.Path];ok{t.Fatal("duplicate occurrence path")}
  o:=parseThreadRecord(t,r);byPath[o.Path]=o;byID[o.ID]=append(byID[o.ID],o);byBlob[o.Blob]=true
 }
 if len(byPath)!=9||len(byID)!=8||len(byBlob)!=8{t.Fatal("unexpected occurrence cardinality")}
 roots,unique,ambiguous,missing:=0,0,0,0
 for _,o:=range byPath{
  if o.Parent==""{roots++;continue}
  switch len(byID[o.Parent]){case 0:missing++;case 1:unique++;case 2:ambiguous++;default:t.Fatal("unexpected multiplicity")}
 }
 if roots!=1||unique!=7||ambiguous!=1||missing!=0{t.Fatalf("roots=%d unique=%d ambiguous=%d missing=%d",roots,unique,ambiguous,missing)}
 for _,c:=range f.Clusters{for _,m:=range c.Members{if m.Basis=="byte_copy"{
  a,b:=byPath[c.Canonical],byPath[m.Path]
  if a.Path==""||b.Path==""||a.Path==b.Path||a.Blob!=b.Blob||a.ID!=b.ID{t.Fatal("publisher duplicate witness not recovered")}
 }}}
 t.Logf("occurrence-preserving=%d hash-only=%d message-id-only=%d roots=%d unique-parent=%d ambiguous-parent=%d missing=%d",len(byPath),len(byBlob),len(byID),roots,unique,ambiguous,missing)
}

func TestOrgSmithAttachmentAndQrelScope(t *testing.T){
 f:=loadThread(t)
 standalone,e:=base64.StdEncoding.DecodeString(f.Attachment.Base64);if e!=nil{t.Fatal(e)}
 if gitBlobID(standalone)!=f.Attachment.Blob{t.Fatal("standalone DOCX blob mismatch")}
 byPath:=map[string]bool{}
 exact:=0
 for _,r:=range f.Records{
  byPath[r.Path]=true;o:=parseThreadRecord(t,r)
  for n,b:=range o.Attachments{
   if n==filepath.Base(f.Attachment.Path){
    if !bytes.Equal(standalone,b){t.Fatal("attachment bytes disagree with canonical document")}
    altered:=append([]byte(nil),b...);altered[0]^=1
    if sha256.Sum256(altered)==sha256.Sum256(standalone){t.Fatal("mutation control")}
    exact++
   }
  }
 }
 if exact!=1{t.Fatal("attachment match count",exact)}
 zr,e:=zip.NewReader(bytes.NewReader(standalone),int64(len(standalone)));if e!=nil{t.Fatal(e)}
 body:=""
 for _,z:=range zr.File{if z.Name=="word/document.xml"{
  if z.UncompressedSize64>1024*1024{t.Fatal("XML bound")}
  rc,e:=z.Open();if e!=nil{t.Fatal(e)}
  raw,e:=boundedRead(rc,1024*1024);rc.Close();if e!=nil{t.Fatal(e)}
  x:=xml.NewDecoder(bytes.NewReader(raw));var words []string
  for{token,e:=x.Token();if e==io.EOF{break};if e!=nil{t.Fatal(e)};if c,ok:=token.(xml.CharData);ok{words=append(words,string(c))}}
  body=strings.Join(words," ")
 }}
 if !strings.Contains(body,"Barrera Group"){t.Fatal("standalone document text witness")}
 foundEML,foundMixed:=0,0
 for _,path:=range f.Task.Required{
  if byPath[path]{foundEML++;foundMixed++}else if path==f.Attachment.Path{foundMixed++}
 }
 if f.Task.ID!="q:0003"||len(f.Task.Required)!=15||foundEML!=8||foundMixed!=9{t.Fatal("publisher qrel scope drift")}
 if foundMixed==len(f.Task.Required){t.Fatal("partial source set promoted as complete")}
 t.Logf("exact attached DOCX match=%d, publisher required evidence=%d, EML=%d, EML+standalone DOCX=%d, missing=%d",exact,len(f.Task.Required),foundEML,foundMixed,len(f.Task.Required)-foundMixed)
}
