// GPU R02: public-source-only pinned donor identity and anchor audit.
// This does not execute, redistribute, or qualify GPU instruction semantics.
package main

import (
 "bytes"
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

type Source struct { Name string `json:"name"`; Repository string `json:"repository"`; Revision string `json:"revision"`; Path string `json:"path"`; GitBlobSHA1 string `json:"expected_git_blob_sha1"`; Role string `json:"role"`; LicenseRisk string `json:"license_risk"`; Anchors []string `json:"anchors"` }
type Evidence struct { Source Source `json:"source"`; SHA256 string `json:"observed_sha256"`; Bytes int `json:"bytes"`; AnchorsFound []string `json:"anchors_found"`; Verified bool `json:"source_identity_verified"`; FunctionalEmulationProven bool `json:"functional_emulation_proven"` }
type Report struct { Schema string `json:"schema"`; Status string `json:"status"`; Sources []Evidence `json:"sources"`; RejectedBadBlob int `json:"rejected_bad_blob"`; RejectedMissingAnchor int `json:"rejected_missing_anchor"`; Fidelity string `json:"fidelity"`; Limitations []string `json:"limitations"` }

// Deliberately small, exact and public-only. No private artifacts or vendor firmware.
var sources = []Source{
 {"T210-QEMU-device", "yellows8/tegra_qemu", "1e835d58bbf9ad818047ceba2257f1dcbda3911b", "hw/arm/tegra2/ahb/gpu/gpu.c", "2f05a5331a33bff87cb0aac98a8e3773318b63e8", "T210 MMIO/GMMU/command base", "GPL-2.0-or-later; check submodule provenance", []string{"host1x","gmmu"}},
 {"NVIDIA-compute-class", "NVIDIA/open-gpu-doc", "9fdf5c4062007929d9f4e6cbad9c9771fe61b880", "classes/compute/clb1c0.h", "fcbc33b472df693ee5bb439c0602ac8ed3aebd24", "Maxwell Compute B methods", "MIT-like notice in file", []string{"MAXWELL_COMPUTE_B", "NVB1C0_SET_OBJECT"}},
 {"NVIDIA-compute-QMD", "NVIDIA/open-gpu-doc", "9fdf5c4062007929d9f4e6cbad9c9771fe61b880", "classes/compute/clb1c0qmd.h", "ca98206ada06103919a30f1e1cad2d0a51061cba", "Compute B QMD bitfields", "MIT-like notice in file", []string{"QMD", "NVB1C0"}},
 {"deko3d-producer", "devkitPro/deko3d", "373bfd43d8b2d805fa2eb7d406dbb823032df958", "source/maxwell/gpu_compute.cpp", "9c6d60e908b27457b323907984f1409760bf3fcc", "genuine GM20B command producer", "zlib source license; Switch driver semantics differ", []string{"Qmd", "Compute", "Launch"}},
 {"ScarletNX-SM53-semantics", "scarletnx/ScarletNX", "ec3b863163403ea7f669a61380d9380a876b3e54", "src/nx/gpu/shader/sail/sm53.sail", "d9b6bfa9cb444f970b4576b57ec5842bfd95a46c", "formal Maxwell instruction semantics source", "GPL-3.0-or-later; do NOT blindly link into GPLv2-only consumer", []string{"R_read","R_write", "Field"}},
 {"ScarletNX-compute", "scarletnx/ScarletNX", "ec3b863163403ea7f669a61380d9380a876b3e54", "src/nx/gpu/maxwell/compute.c", "2ea18e84924155373d21a60c25b9dd9564e5a399", "SM53 Maxwell GPU/compute front-end reference", "GPL-3.0-or-later and imported Eden/yuzu provenance", []string{"QMD_BYTES", "method_call"}},
 {"Eden-Maxwell-decoder", "eden-emulator/mirror", "ef22d01ad266118edfd67c7e04a07e4f019023a8", "src/shader_recompiler/frontend/maxwell/decode.cpp", "251b370efa70326cf1133985ae37aa763caf83cc", "Maxwell opcode-decoder reference", "mixed GPL-3.0-or-later/GPL-2.0-or-later", []string{"MaskValueFromEncoding"}},
 {"NAK-compiler-provenance", "sharifhsn/deko-shader-compiler", "4df762641d6d920f8b352cc787847e16a260af5a", "THIRD_PARTY.toml", "03fa13d692c7a257641ecdc57192fca645da561e", "GM20B NAK/Naga shader compiler donor chain", "MIT with Mesa/MIT, deko/zlib upstream notices", []string{"Mesa NAK","Deko3D DKSH"}},
 {"T210-Linux-device-tree", "torvalds/linux", "adc218676eef25575469234709c2d87185ca223a", "arch/arm64/boot/dts/nvidia/tegra210.dtsi", "882b1d1f4ada8d9e275e5a6bee633a21cc6cdb2d", "GPU MMIO/IRQ/IOMMU topology", "GPL kernel data; do not infer driver or firmware rights", []string{"nvidia,gm20b","gpu@57000000"}},
}

func blobID(b []byte) string {h:=sha1.New();fmt.Fprintf(h,"blob %d\x00",len(b));h.Write(b);return hex.EncodeToString(h.Sum(nil))}
func verify(s Source, b []byte) (Evidence,error) {
 e:=Evidence{Source:s,Bytes:len(b),SHA256:fmt.Sprintf("%x",sha256.Sum256(b)),FunctionalEmulationProven:false}
 if len(b)==0 { return e,errors.New("empty source") }
 if blobID(b)!=s.GitBlobSHA1 {return e,fmt.Errorf("git blob SHA1 mismatch: %s",s.Name)}
 for _,a:=range s.Anchors { if !bytes.Contains(b,[]byte(a)){return e,fmt.Errorf("missing required source anchor %q in %s",a,s.Name)};e.AnchorsFound=append(e.AnchorsFound,a)}
 e.Verified=true;return e,nil
}
func fetch(ctx context.Context, c *http.Client, s Source) ([]byte,error) {
 if !strings.Contains(s.Repository,"/") || len(s.Revision)!=40 || strings.ContainsAny(s.Path,"\r\n\\?") || strings.Contains(s.Path,"..") {return nil,errors.New("invalid exact source selector")}
 url:="https://raw.githubusercontent.com/"+s.Repository+"/"+s.Revision+"/"+s.Path
 req,e:=http.NewRequestWithContext(ctx,"GET",url,nil);if e!=nil{return nil,e}
 req.Header.Set("User-Agent","cre-gpu-r02-public-donor-audit")
 res,e:=c.Do(req);if e!=nil{return nil,e};defer res.Body.Close()
 if res.StatusCode!=200{return nil,fmt.Errorf("source fetch HTTP %d: %s",res.StatusCode,s.Name)}
 b,e:=io.ReadAll(io.LimitReader(res.Body,512*1024+1));if e!=nil{return nil,e};if len(b)>512*1024{return nil,errors.New("source file exceeds 512 KiB")};return b,nil
}
func run(out string) error {
 if out=="" {return errors.New("output directory is required")}
 if e:=os.MkdirAll(out,0755);e!=nil{return e}
 ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second);defer cancel()
 c:=&http.Client{Timeout:20*time.Second}
 report:=Report{Schema:"cre.gpu.donor-pins/1",Status:"FAIL",Fidelity:"PUBLIC_SOURCE_IDENTITY_AND_ANCHOR_ONLY",Limitations:[]string{"No GPU execution, command correctness, driver ABI, compiler fidelity, physical validation or license approval was established.","Each upstream license and derivative integration must be reviewed separately by MAF/source owner.","Raw donor source is not published in the evidence archive."}}
 for _,s:=range sources {b,e:=fetch(ctx,c,s);if e!=nil{return fmt.Errorf("%s: %w",s.Name,e)};ev,e:=verify(s,b);if e!=nil{return e};report.Sources=append(report.Sources,ev)}
 // Deliberate adverse controls must be rejected by the same verifier.
 bad:=sources[0];bad.GitBlobSHA1=strings.Repeat("0",40)
 a,_:=fetch(ctx,c,sources[0]);if _,e:=verify(bad,a);e==nil{return errors.New("wrong source pin admitted")};report.RejectedBadBlob++
 missing:=sources[0];missing.Anchors=[]string{"this-never-appears-on-tegra-in-the-pinned-source"}
 if _,e:=verify(missing,a);e==nil{return errors.New("missing source anchor admitted")};report.RejectedMissingAnchor++
 report.Status="PASS"
 data,e:=json.MarshalIndent(report,"","  ");if e!=nil{return e};data=append(data,'\n')
 if e=os.WriteFile(filepath.Join(out,"donor-pins.json"),data,0644);e!=nil{return e}
 fmt.Printf("PINNED_DONORS=%d BAD_BLOB_REFUSED=%d MISSING_ANCHOR_REFUSED=%d SCOPE=%s\n",len(report.Sources),report.RejectedBadBlob,report.RejectedMissingAnchor,report.Fidelity)
 return nil
}
func main(){p:=flag.String("out","out","Existing public-safe output directory");flag.Parse();if e:=run(*p);e!=nil{fmt.Fprintln(os.Stderr,e);os.Exit(1)}}