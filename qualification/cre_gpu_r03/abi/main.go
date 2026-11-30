// SPDX-License-Identifier: MIT
// Bound actual publicly mirrored L4T R32.7.6 UAPI declarations to a non-executable compatibility census.
package main

import (
 "bufio"
 "bytes"
 "crypto/sha1"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "os"
 "path/filepath"
 "sort"
 "strings"
)
const sourceRevision = "7fbefcbf4b39643ab414454e6e4154865b333757"
const uapiGitBlob = "873e787f17b67e8140fc7fc6d95b055f31de8ae2"
const priorMAFContent = "sha256:23b32181d61d4100bd7bd37eed558586e113c9b40f91599ae955babb37ce1542"
var anchors = []string{
 "NVGPU_GPU_IOCTL_GET_CHARACTERISTICS",
 "NVGPU_GPU_IOCTL_OPEN_CHANNEL",
 "NVGPU_IOCTL_CHANNEL_ALLOC_GPFIFO",
 "NVGPU_IOCTL_CHANNEL_SUBMIT_GPFIFO",
 "NVGPU_AS_IOCTL_MAP_BUFFER_EX",
 "NVGPU_TSG_IOCTL_BIND_CHANNEL",
}
type Decl struct {
 Name string
 Expression string
 Family string
 SourceStatus string
}
func blobSHA1(b []byte)string{
 h:=sha1.New();fmt.Fprintf(h,"blob %d%c",len(b),0);h.Write(b);return hex.EncodeToString(h.Sum(nil))
}
func family(name string)string{
 switch {
 case strings.HasPrefix(name,"NVGPU_GPU_IOCTL_"):return "GPU"
 case strings.HasPrefix(name,"NVGPU_IOCTL_CHANNEL_"):return "CHANNEL"
 case strings.HasPrefix(name,"NVGPU_TSG_IOCTL_"),strings.HasPrefix(name,"NVGPU_IOCTL_TSG_"):return "TSG"
 case strings.HasPrefix(name,"NVGPU_AS_IOCTL_"):return "AS"
 case strings.HasPrefix(name,"NVGPU_DBG_"):return "DBG"
 case strings.HasPrefix(name,"NVGPU_EVENT_IOCTL_"):return "EVENT"
 case strings.HasPrefix(name,"NVGPU_CTXSW_"):return "CTXSW"
 case strings.HasPrefix(name,"NVGPU_SCHED_"):return "SCHED"
 default:return "OTHER"
 }
}
func isIOExpression(x string)bool{
 return strings.Contains(x,"_IO(")||strings.Contains(x,"_IOR(")||strings.Contains(x,"_IOW(")||strings.Contains(x,"_IOWR(")
}
func scanDefinitions(raw []byte)([]Decl,error){
 var defs []Decl
 scanner:=bufio.NewScanner(bytes.NewReader(raw));scanner.Buffer(make([]byte,0,65536),2*1024*1024)
 seen:=map[string]bool{}
 for scanner.Scan(){
  line:=scanner.Text()
  if !strings.HasPrefix(line,"#define ") {continue}
  for strings.HasSuffix(strings.TrimSpace(line), "\\") {
   if !scanner.Scan(){return nil,errors.New("truncated UAPI macro continuation")}
   line=strings.TrimSuffix(strings.TrimSpace(line),"\\")+" "+strings.TrimSpace(scanner.Text())
  }
  words:=strings.Fields(line)
  if len(words)<3||words[0]!="#define"{continue}
  name:=words[1];expression:=strings.Join(words[2:]," ")
  if !strings.HasPrefix(name,"NVGPU_")||!strings.Contains(name,"IOCTL")||!isIOExpression(expression){continue}
  if seen[name]{return nil,fmt.Errorf("duplicate ioctl %s",name)}
  seen[name]=true
  defs=append(defs,Decl{Name:name,Expression:expression,Family:family(name),SourceStatus:"DECLARED_NOT_IMPLEMENTED"})
 }
 if err:=scanner.Err();err!=nil{return nil,err}
 sort.Slice(defs,func(i,j int)bool{return defs[i].Name<defs[j].Name})
 return defs,nil
}
func verify(b []byte)([]Decl,error){
 if blobSHA1(b)!=uapiGitBlob{return nil,errors.New("unverified or mutated exact R32.7.6 UAPI blob")}
 d,err:=scanDefinitions(b);if err!=nil{return nil,err}
 if len(d)!=128{return nil,fmt.Errorf("unexpected source ioctl count: %d",len(d))}
 names:=map[string]bool{}
 for _,x:=range d {names[x.Name]=true;if x.Family=="OTHER"{return nil,fmt.Errorf("unknown ioctl family %s",x.Name)}}
 for _,a:=range anchors {if !names[a]{return nil,fmt.Errorf("missing required ABI anchor %s",a)}}
 return d,nil
}
func main1(source,out string)error{
 raw,err:=os.ReadFile(source);if err!=nil{return err}
 d,err:=verify(raw);if err!=nil{return err}
 sha:=sha256.Sum256(raw);counts:=map[string]int{}
 for _,x:=range d{counts[x.Family]++}
 if len(counts)!=8 {return fmt.Errorf("expected 8 ioctl families, got %d",len(counts))}
 altered:=append(append([]byte{},raw...),byte('X'))
 wrongRefusal:=false
 if _,e:=verify(altered);e!=nil{wrongRefusal=true}
 missing:=bytes.Replace(raw,[]byte("NVGPU_GPU_IOCTL_GET_CHARACTERISTICS"),[]byte("NVGPU_GPU_IOCTL_ABSENT_CHARACTERISTICS"),1)
 missingRefusal:=false
 if _,e:=verify(missing);e!=nil{missingRefusal=true}
 if !wrongRefusal||!missingRefusal{return errors.New("unverified UAPI negative incorrectly admitted")}
 output:=map[string]any{
  "schema":"cre.gpu.nvgpu-uapi-declarations/1","source_repo":"OE4T/linux-nvgpu",
  "source_revision":sourceRevision,"source_path":"include/uapi/linux/nvgpu.h",
  "source_git_blob_sha1":uapiGitBlob,"source_sha256":hex.EncodeToString(sha[:]),
  "previous_exact_MAF_candidate_digest":priorMAFContent,
  "source_declarations":d,"count":len(d),"family_counts":counts,"required_anchors":anchors,
  "wrong_bytes_refused":wrongRefusal,"missing_anchor_refused":missingRefusal,
  "driver_abi_execution_qualified":false,"actual_jetson_driver_initialized":false,
  "ioctl_numeric_encoding_qualified":false,"source_mirror_vs_official_archive_verified":false,
  "meaning":"EXACT_GPL_SOURCE_DECLARATION_CENSUS_ONLY; never claim executable ioctl support",
 }
 b,err:=json.MarshalIndent(output,"","  ");if err!=nil{return err}
 if err:=os.MkdirAll(out,0755);err!=nil{return err}
 if err:=os.WriteFile(filepath.Join(out,"nvgpu-uapi-declarations.json"),append(b,byte(10)),0644);err!=nil{return err}
 fmt.Printf("NVGPU_UAPI_CENSUS_PASS source_macro_declarations=%d families=%d verified_git_blob=%s\n",len(d),len(counts),uapiGitBlob)
 return nil
}
func main(){
 source:=flag.String("source","","exact source UAPI header from previously verified R03 acquisition")
 out:=flag.String("out","out","metadata output");flag.Parse()
 if *source==""{fmt.Fprintln(os.Stderr,"--source is required");os.Exit(2)}
 if err:=main1(*source,*out);err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}
