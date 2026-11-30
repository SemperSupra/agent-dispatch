package main

import (
 "crypto/rand"
 "encoding/json"
 "net"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"
)

func keyFile(t *testing.T) (string,[]byte) {
 t.Helper()
 var secret [32]byte
 if _,err:=rand.Read(secret[:]);err!=nil {t.Fatal(err)}
 path:=filepath.Join(t.TempDir(),"enrollment.key")
 if err:=os.WriteFile(path,secret[:],0600);err!=nil {t.Fatal(err)}
 return path,secret[:]
}
func TestStrictIdentityAndNegativeAdmission(t *testing.T) {
 path,key:=keyFile(t)
 if _,err:=readKey(path);err!=nil {t.Fatal(err)}
 id:="jfl-nano-owner-fixture"
 now:=time.Unix(1850000000,0)
 b,err:=newBeacon(id,key,now);if err!=nil {t.Fatal(err)}
 raw,_:=json.Marshal(b)
 seen:=map[string]bool{}
 if _,err:=verify(raw,id,key,now,seen);err!=nil {t.Fatal(err)}
 if _,err:=verify(raw,id,key,now,seen);err==nil {t.Fatal("replay accepted")}
 if _,err:=verify(raw,id,key,now.Add(121*time.Second),map[string]bool{});err==nil {t.Fatal("stale accepted")}
 if _,err:=verify(raw,"jfl-nano-different",key,now,map[string]bool{});err==nil {t.Fatal("foreign device admitted")}
 tampered:=b;tampered.DeviceID="jfl-nano-forgery"
 evil,_:=json.Marshal(tampered)
 if _,err:=verify(evil,id,key,now,map[string]bool{});err==nil {t.Fatal("forged identity admitted")}
 tampered=b;tampered.Timestamp++
 evil,_=json.Marshal(tampered)
 if _,err:=verify(evil,id,key,now,map[string]bool{});err==nil {t.Fatal("unsigned mutation admitted")}
 altered:=append([]byte(nil...),key...);altered[0]^=0x01
 if _,err:=verify(raw,id,altered,now,map[string]bool{});err==nil {t.Fatal("unknown secret admitted")}
 if _,err:=verify([]byte(strings.Repeat("a",1200)),id,key,now,map[string]bool{});err==nil {t.Fatal("oversized packet admitted")}
 if !allowedLocal(net.ParseIP("127.0.0.1"))||!allowedLocal(net.ParseIP("192.168.1.12"))||
    allowedLocal(net.ParseIP("8.8.8.8"))||allowedLocal(net.ParseIP("255.255.255.255")) {
    t.Fatal("Unbounded or public destination admitted")
 }
 if err:=os.Chmod(path,0644);err!=nil {t.Fatal(err)}
 if _,err:=readKey(path);err==nil {t.Fatal("world-readable enrollment key accepted")}
}
func TestActualLoopbackAuthenticatedPresence(t *testing.T) {
 path,key:=keyFile(t)
 id:="jfl-nano-test-device"
 conn,err:=net.ListenUDP("udp",&net.UDPAddr{IP:net.ParseIP("127.0.0.1"),Port:0})
 if err!=nil {t.Fatal(err)}
 port:=conn.LocalAddr().(*net.UDPAddr).Port
 conn.Close()
 addr:=net.JoinHostPort("127.0.0.1",itoa(port))
 receipt:=filepath.Join(t.TempDir(),"first-seen.json")
 done:=make(chan error,1)
 go func(){done<-listen(id,key,addr,3,receipt)}()
 time.Sleep(100*time.Millisecond)
 if err:=send(id,key,addr);err!=nil {t.Fatal(err)}
 select {
 case err:=<-done:if err!=nil {t.Fatal(err)}
 case <-time.After(4*time.Second):t.Fatal("auth listener did not accept valid local beacon")
 }
 observed,err:=os.ReadFile(receipt)
 if err!=nil {t.Fatal(err)}
 var j map[string]any
 if err:=json.Unmarshal(observed,&j);err!=nil {t.Fatal(err)}
 if j["pass"]!=true||j["source_ip"]!="127.0.0.1"||
    j["status"]!="ENROLLED_LOCAL_DEVICE_SEEN_READONLY"||
    j["device_commands_executed"]!=false||j["physical_boot_qualified"]!=false {t.Fatal("Invalid presence-only receipt")}
 info,err:=os.Stat(receipt);if err!=nil {t.Fatal(err)}
 if info.Mode().Perm()!=0600 {t.Fatalf("unsafe receipt permissions %v",info.Mode().Perm())}
 if err:=listen(id,key,addr,1,receipt);err==nil {t.Fatal("existing result overwritten")}
 if _,err:=readKey(path);err!=nil {t.Fatal(err)}
}
func TestPublicTargetRefusal(t *testing.T) {
 _,key:=keyFile(t)
 if err:=send("jfl-nano-test-device",key,"8.8.8.8:44444");err==nil {
  t.Fatal("public control destination accepted")
 }
 if err:=send("jfl-nano-test-device",key,"127.0.0.1:53");err==nil {
  t.Fatal("privileged remote port accepted")
 }
}
func itoa(n int) string { return strings.TrimSpace(stringDigits(n)) }
func stringDigits(n int) string {
 if n==0{return "0"};if n<0{return ""}
 s:=""
 for n>0 {s=string(rune('0'+n%10))+s;n/=10}
 return s
}
