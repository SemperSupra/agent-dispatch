// SPDX-License-Identifier: MIT
package main
import "testing"
func TestExactSourceCatalog(t *testing.T) {
 if len(targets)!=4 {t.Fatalf("expected 4 immutable original-stock candidates, got %d",len(targets))}
 for _,x:=range targets{if err:=validate(x);err!=nil {t.Fatalf("%s: %v",x.ID,err)}}
}
func TestAdversarialWrongReleaseBoardAndHost(t *testing.T) {
 x:=targets[0];x.Version="32.7.5";if validate(x)==nil{t.Fatal("wrong L4T release accepted")}
 x=targets[3];x.Board="nano2gb";if validate(x)==nil{t.Fatal("2GB stock as 4GB accepted")}
 x=targets[1];x.URL="https://example.com/public_sources.tbz2";if validate(x)==nil{t.Fatal("host substitution accepted")}
 x=targets[2];x.URL+="?token=secret";if validate(x)==nil{t.Fatal("tokenized URL accepted")}
 x=targets[3];x.URL+=".pdf";if validate(x)==nil{t.Fatal("unexpected package type accepted")}
}
