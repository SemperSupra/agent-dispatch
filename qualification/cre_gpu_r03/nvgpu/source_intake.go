// SPDX-License-Identifier: MIT
// Bounded acquisition of exact open-source nvgpu references for GM20B.
package main

import (
 "context"
 "crypto/sha1"
 "crypto/sha256"
 "encoding/hex"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "net/http"
 "os"
 "path/filepath"
 "strings"
 "time"
)

const revision = "7fbefcbf4b39643ab414454e6e4154865b333757"
const repository = "OE4T/linux-nvgpu"
const schema = "cre.gpu.nvgpu-source-intake/1"

// These are per-file Git *blob* OIDs, not SHA-256 or Foundry identities.
type Source struct {
 Path string `json:"path"`
 Blob string `json:"git_blob_sha1"`
 License string `json:"license"`
}
var sources = []Source{
 {"include/uapi/linux/nvgpu.h", "873e787f17b67e8140fc7fc6d95b055f31de8ae2", "GPL-2.0-only"},
 {"drivers/gpu/nvgpu/os/linux/ioctl.c", "a40df2ad67496b6f5ffb1b9590604d00b98f4647", "GPL-2.0-only"},
 {"drivers/gpu/nvgpu/os/linux/ioctl_channel.c", "0f39cc7a71b2405b43c09fa88c2f7dca2a0745ba", "GPL-2.0-only"},
 {"drivers/gpu/nvgpu/os/linux/ioctl_as.c", "f0cec178beacd600556c4a1f86a0a577ddcd00e8", "GPL-2.0-only"},
 {"drivers/gpu/nvgpu/os/linux/ioctl_ctrl.c", "c6ba6a02376a27a6dc14c6213430242f624f407e", "GPL-2.0-only"},
 {"drivers/gpu/nvgpu/os/linux/ioctl_tsg.c", "296b02b201d226a55df0272d46b34cbde392a41f", "GPL-2.0-only"},
 {"drivers/gpu/nvgpu/gm20b/gr_gm20b.c", "23950ed1675d50d17cf6542c0e1848b68ccae63d", "MIT"},
 {"drivers/gpu/nvgpu/gm20b/fifo_gm20b.c", "f866b6bb894cb53016d6e40551bb51b0d58ec893", "MIT"},
}

type Member struct {
 Source
 Bytes int `json:"size_bytes"`
 SHA256 string `json:"raw_sha256"`
}
type Result struct {
 Schema string `json:"schema"`
 Repository string `json:"repository"`
 ExactRevision string `json:"exact_revision"`
 ReferenceOnly bool `json:"oe4t_mirror_not_official_bsp_tar_verified"`
 ByteVerified bool `json:"all_source_bytes_verified"`
 Members []Member `json:"members"`
 Negatives map[string]bool `json:"negative_controls"`
 MAFStatus string `json:"maf_status"`
 ProhibitedClaims []string `json:"not_qualified"`
}

func blobSHA1(b []byte) string {
 h := sha1.New()
 fmt.Fprintf(h, "blob %d%c", len(b), 0)
 h.Write(b)
 return hex.EncodeToString(h.Sum(nil))
}
func licensePresent(license string, b []byte) bool {
 s := string(b)
 switch license {
 case "GPL-2.0-only":
  return strings.Contains(s, "GNU General Public License") && strings.Contains(s, "version 2")
 case "MIT":
  return strings.Contains(s, "Permission is hereby granted") && strings.Contains(s, "THE SOFTWARE IS PROVIDED")
 }
 return false
}
func validPath(p string) bool {
 return p != "" && filepath.IsLocal(p) && !strings.Contains(p, "\\") && p == filepath.ToSlash(filepath.Clean(p)) && !strings.HasPrefix(p, ".")
}
func verifySource(source Source, content []byte) error {
 if !validPath(source.Path) {return errors.New("unsafe source path")}
 if len(source.Blob) != 40 {return errors.New("missing exact source pin")}
 if blobSHA1(content) != source.Blob {return fmt.Errorf("unmatched Git blob for %s", source.Path)}
 if !licensePresent(source.License, content) {return fmt.Errorf("missing permitted license declaration for %s", source.Path)}
 return nil
}
func client() *http.Client {
 return &http.Client{Timeout: 45*time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
  if len(via)>4 || req.URL.Scheme!="https" || req.URL.Host!="raw.githubusercontent.com" {return errors.New("source redirect outside trusted host")}
  return nil
 }}
}
func download(ctx context.Context, c *http.Client, source Source) ([]byte,error) {
 u := "https://raw.githubusercontent.com/"+repository+"/"+revision+"/"+source.Path
 req,err:=http.NewRequestWithContext(ctx,http.MethodGet,u,nil);if err!=nil{return nil,err}
 resp,err:=c.Do(req);if err!=nil{return nil,err};defer resp.Body.Close()
 if resp.StatusCode != 200 {return nil,fmt.Errorf("upstream %s returned HTTP %d",source.Path,resp.StatusCode)}
 body,err:=io.ReadAll(io.LimitReader(resp.Body,4*1024*1024+1))
 if err!=nil{return nil,err}
 if len(body)>4*1024*1024 {return nil,errors.New("source exceeded per-file limit")}
 return body,nil
}
func run(out string) error {
 if len(sources)!=8 {return errors.New("unexpected source inventory")}
 if err:=os.MkdirAll(filepath.Join(out,"source-files"),0700);err!=nil{return err}
 c:=client();ctx:=context.Background()
 seen:=map[string]bool{}
 result:=Result{Schema:schema,Repository:repository,ExactRevision:revision,ReferenceOnly:true,
  MAFStatus:"LOCAL_ADOPTION_PENDING",Members:[]Member{},Negatives:map[string]bool{},
  ProhibitedClaims:[]string{"official_nvidia_bsp_archive_bytes_verified","full_driver_archive_custody","guest_nvgpu_driver_initialized","proprietary_firmware_acquired","physical_jetson_hil"}}
 for _,s:=range sources {
  if seen[s.Path] || !validPath(s.Path){return errors.New("duplicated or unsafe donor path")}
  seen[s.Path]=true
  body,err:=download(ctx,c,s);if err!=nil{return err}
  if err:=verifySource(s,body);err!=nil{return err}
  h:=sha256.Sum256(body)
  result.Members=append(result.Members,Member{Source:s,Bytes:len(body),SHA256:hex.EncodeToString(h[:])})
  dst:=filepath.Join(out,"source-files",filepath.FromSlash(s.Path))
  if err:=os.MkdirAll(filepath.Dir(dst),0700);err!=nil{return err}
  if err:=os.WriteFile(dst,body,0600);err!=nil{return err}
  if s.Path==sources[0].Path {
   tampered:=s;tampered.Blob="0000000000000000000000000000000000000000"
   result.Negatives["wrong_git_blob_refused"]=verifySource(tampered,body)!=nil
   altered:=[]byte(strings.Replace(string(body),"GNU General Public License","altered reference",1))
   result.Negatives["altered_license_refused"]=verifySource(s,altered)!=nil
  }
 }
 if !result.Negatives["wrong_git_blob_refused"]||!result.Negatives["altered_license_refused"] {return errors.New("adversarial checks failed")}
 result.ByteVerified=true
 raw,err:=json.MarshalIndent(result,"","  ");if err!=nil{return err}
 if err:=os.WriteFile(filepath.Join(out,"source-intake.json"),append(raw,'\n'),0600);err!=nil{return err}
 fmt.Printf("SOURCE_PIN_PASS files=%d bad_blob_refused=%v changed_license_refused=%v exact_revision=%s\n",
  len(result.Members),result.Negatives["wrong_git_blob_refused"],result.Negatives["altered_license_refused"],revision)
 return nil
}
func main() {
 out:=flag.String("out","out","temporary source-only work directory (source bodies never uploaded)");flag.Parse()
 if err:=run(*out);err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}
