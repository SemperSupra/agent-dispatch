// SPDX-License-Identifier: MIT
package main

import (
 "strings"
 "testing"
)
func TestInventoryScope(t *testing.T) {
 if len(sources)!=8 {t.Fatalf("expected 8 explicitly pinned source files, found %d",len(sources))}
 if revision!="7fbefcbf4b39643ab414454e6e4154865b333757" {t.Fatal("unreviewed upstream revision")}
 seen:=map[string]bool{}
 for _,s:=range sources {
  if seen[s.Path]||!validPath(s.Path)||len(s.Blob)!=40 {t.Fatalf("invalid path or blob: %+v",s)}
  seen[s.Path]=true
  if s.License!="GPL-2.0-only"&&s.License!="MIT" {t.Fatalf("license not reviewed: %+v",s)}
 }
}
func TestGitBlobAndRefusal(t *testing.T){
 b:=[]byte("hello\n")
 if got:=blobSHA1(b);got!="ce013625030ba8dba906f756967f9e9ca394464a" {t.Fatalf("wrong Git blob %s",got)}
 s:=Source{Path:"subset/test.h",Blob:blobSHA1(b),License:"GPL-2.0-only"}
 if verifySource(s,b)==nil {t.Fatal("license missing incorrectly accepted")}
 licensed:=[]byte("/* GNU General Public License version 2 */\n")
 s.Blob=blobSHA1(licensed)
 if err:=verifySource(s,licensed);err!=nil {t.Fatal(err)}
 s.Blob=strings.Repeat("0",40)
 if verifySource(s,licensed)==nil {t.Fatal("wrong blob incorrectly accepted")}
 s.Blob=blobSHA1(licensed);s.Path="../escape"
 if verifySource(s,licensed)==nil {t.Fatal("path traversal incorrectly accepted")}
}
func TestVendorRightsCannotBeInferred(t *testing.T){
 if licensePresent("proprietary",[]byte("NVIDIA")) {t.Fatal("proprietary payload incorrectly admitted")}
 if licensePresent("MIT",[]byte("Permission is hereby granted")) {t.Fatal("partial rights notice incorrectly admitted")}
 if !licensePresent("MIT",[]byte("Permission is hereby granted; THE SOFTWARE IS PROVIDED")) {t.Fatal("MIT source anchor failed")}
}
