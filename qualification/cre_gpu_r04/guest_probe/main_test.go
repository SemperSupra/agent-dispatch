// SPDX-License-Identifier: MIT
package main
import (
 "strings"
 "testing"
)
func TestBoundedNominalDeniesNativeGPUExecution(t *testing.T) {
 r:=execute(mk("nominal"))
 if r.FinalVerdict!="REFUSED_EXECUTION_BACKEND_NOT_ADMITTED"{t.Fatalf("incorrect final verdict %q",r.FinalVerdict)}
 if len(r.Events)!=8{t.Fatalf("unexpected event count %d",len(r.Events))}
 for i,e:=range r.Events{
  if i<7 && (e.Status!="MODELED_ONLY"||!e.Modeled||e.ObservedHostEffect||e.GuestDriverExecuted||e.CREAuthorized){t.Fatalf("false model event %+v",e)}
 }
 if r.Events[7].Status!="DENIED"||r.HostMemoryWrites!=0||r.ExecutedIOCTLs!=0||r.GuestDriverInitialized{t.Fatal("unapproved native execution")}
}
func TestAdversarialNegativeControls(t *testing.T) {
 for _,name:=range []string{"unknown","stale","cross-process","wrong-role","overflow","no-map","wrong-profile","unsupported"}{
  t.Run(name,func(t *testing.T){
   r:=execute(mk(name))
   if len(r.Events)==0||r.Events[len(r.Events)-1].Status!="DENIED" {t.Fatalf("did not deny %s: %+v",name,r)}
   if !strings.HasPrefix(r.FinalVerdict,"REFUSED_"){t.Fatalf("false admission: %s",r.FinalVerdict)}
   if r.HostMemoryWrites!=0||r.ExecutedIOCTLs!=0||r.PhysicalGPUObserved||r.GuestDriverInitialized{t.Fatal("false authority")}
  })
 }
}
func TestBoundedMemoryAndStrictSourceIdentifiers(t *testing.T){
 s:=mk("nominal")
 s.Steps[5].GPUVirtualAddress=windowBase-4096
 r:=execute(s);if r.FinalVerdict!="REFUSED_UNSUPPORTED_OR_UNPROTECTED_MAPPING"{t.Fatal(r.FinalVerdict)}
 s=mk("nominal");s.Steps[5].GPUVirtualAddress=windowLimit-4096;s.Steps[5].ByteCount=4096
 r=execute(s);if r.FinalVerdict!="REFUSED_EXECUTION_BACKEND_NOT_ADMITTED"{t.Fatal(r.FinalVerdict)}
 s=mk("nominal");s.Steps[5].GPUVirtualAddress=windowLimit-1024;s.Steps[5].ByteCount=2048
 r=execute(s);if r.FinalVerdict!="REFUSED_UNSUPPORTED_OR_UNPROTECTED_MAPPING"{t.Fatal(r.FinalVerdict)}
 s=mk("nominal");s.Steps=append(s.Steps,s.Steps...);s.Steps=append(s.Steps,s.Steps...)
 r=execute(s);if r.FinalVerdict!="REFUSED_SCENARIO_IDENTITY_OR_BUDGET"{t.Fatal(r.FinalVerdict)}
}
