// SPDX-License-Identifier: MIT
// Read-only HTTP metadata probe for original T210 stock archives.
// Never downloads payload bytes or accepts NVIDIA terms.
package main

import (
 "context"
 "encoding/json"
 "flag"
 "fmt"
 "net/http"
 "net/url"
 "os"
 "path/filepath"
 "strings"
 "time"
)
const schema="cre.gpu.r03.nvidia-origins/1"
type Target struct { ID string; Version string; Board string; URL string }
var targets=[]Target{
 {"l4t-t210-bsp","32.7.6","t210","https://developer.nvidia.com/downloads/embedded/l4t/r32_release_v7.6/t210/jetson-210_linux_r32.7.6_aarch64.tbz2"},
 {"l4t-t210-public-sources","32.7.6","t210","https://developer.nvidia.com/downloads/embedded/l4t/r32_release_v7.6/sources/t210/public_sources.tbz2"},
 {"l4t-t210-ubuntu18-rootfs","32.7.6","t210","https://developer.nvidia.com/downloads/embedded/l4t/r32_release_v7.6/t210/tegra_linux_sample-root-filesystem_r32.7.6_aarch64.tbz2"},
 {"jp461-nano4gb-stock-sd","4.6.1","nano4gb","https://developer.nvidia.com/embedded/l4t/r32_release_v7.1/jp_4.6.1_b110_sd_card/jeston_nano/jetson-nano-jp461-sd-card-image.zip"},
}
func isNvidiaHostname(host string)bool{return host=="developer.nvidia.com"||host=="download.nvidia.com"||host=="developer.download.nvidia.com"||strings.HasSuffix(host,".download.nvidia.com")}
func validate(t Target)error{
 u,err:=url.Parse(t.URL);if err!=nil||u.Scheme!="https"||!isNvidiaHostname(u.Host)||u.RawQuery!=""||u.Fragment!=""{return fmt.Errorf("unapproved source origin")}
 if !strings.HasPrefix(t.ID,"l4t-t210-")&&t.ID!="jp461-nano4gb-stock-sd"{return fmt.Errorf("unregistered target ID")}
 if t.ID=="jp461-nano4gb-stock-sd" {
  if t.Version!="4.6.1"||t.Board!="nano4gb"||!strings.Contains(u.Path,"jp_4.6.1_b110_sd_card/jeston_nano/jetson-nano-jp461"){return fmt.Errorf("wrong stock board/release")}
 } else if t.Version!="32.7.6"||t.Board!="t210"||!strings.Contains(u.Path,"r32_release_v7.6/")||!strings.Contains(u.Path,"t210/"){return fmt.Errorf("wrong L4T board/release")}
 if !strings.HasSuffix(u.Path,".tbz2")&&!strings.HasSuffix(u.Path,".zip"){return fmt.Errorf("unexpected package type")}
 return nil
}
func probe(ctx context.Context, t Target)map[string]any {
 o:=map[string]any{"id":t.ID,"version":t.Version,"board":t.Board,"official_url":t.URL,
  "state":"UNKNOWN","payload_bytes_downloaded":false,"actual_raw_sha256":nil,"approved":false,"selected":false}
 if err:=validate(t);err!=nil {o["state"]="REFUSED_UNAPPROVED_TARGET";return o}
 c:=http.Client{Timeout:18*time.Second,CheckRedirect:func(req *http.Request,via []*http.Request)error {
  if len(via)>4||req.URL.Scheme!="https"||!isNvidiaHostname(req.URL.Host){return fmt.Errorf("unqualified redirect")}
  return nil
 }}
 req,err:=http.NewRequestWithContext(ctx,http.MethodHead,t.URL,nil);if err!=nil{o["state"]="REQUEST_BUILD_FAILED";return o}
 req.Header.Set("User-Agent","CRE-GPU-R03-MAF-metadata-probe/1")
 resp,err:=c.Do(req);if err!=nil{o["state"]="HEAD_REQUEST_FAILED_OR_REDIRECT_REFUSED";return o}
 defer resp.Body.Close()
 o["http_status"]=resp.StatusCode
 o["final_host"]=resp.Request.URL.Host
 o["reported_content_type"]=resp.Header.Get("Content-Type")
 if resp.ContentLength>=0{o["reported_content_length"]=resp.ContentLength}
 if resp.StatusCode==http.StatusOK&&resp.ContentLength>0&&!strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")),"text/html") {
  o["state"]="HEAD_METADATA_AVAILABLE_NOT_BYTE_VERIFIED"
 } else {
  o["state"]="HTTP_METADATA_INCONCLUSIVE"
 }
 return o
}
func run(out string)error{
 if err:=os.MkdirAll(out,0755);err!=nil{return err}
 wrong:=targets[0];wrong.Version="32.7.5";negativeRelease:=validate(wrong)!=nil
 wrong=targets[3];wrong.Board="nano2gb";negativeBoard:=validate(wrong)!=nil
 if !negativeBoard||!negativeRelease{return fmt.Errorf("negative controls failed")}
 ctx:=context.Background();observations:=[]map[string]any{}
 for _,t:=range targets{if err:=validate(t);err!=nil{return err}; observations=append(observations,probe(ctx,t))}
 result:=map[string]any{"schema":schema,"source":"official_nvidia_published_release_links","scope":"HTTP_HEAD_METADATA_ONLY",
  "observations":observations,"wrong_board_refused":negativeBoard,"wrong_release_refused":negativeRelease,
  "files_downloaded":0,"archive_sha256_verified":false,"maf_content_manifest_created":false,"nvidia_terms_accepted":false}
 b,err:=json.MarshalIndent(result,"","  ");if err!=nil{return err}
 if err:=os.WriteFile(filepath.Join(out,"origin-head-receipt.json"),append(b,byte(10)),0644);err!=nil{return err}
 for _,ob:=range observations {fmt.Printf("NVIDIA_ORIGIN_HEAD id=%s state=%s status=%v\n",ob["id"],ob["state"],ob["http_status"])}
 return nil
}
func main(){p:=flag.String("out","out","bounded receipt output");flag.Parse();if err:=run(*p);err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}}
