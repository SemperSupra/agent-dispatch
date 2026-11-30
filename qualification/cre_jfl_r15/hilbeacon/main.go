// SPDX-License-Identifier: MIT
// JFL HIL LAN discovery is a one-way authenticated sensor, never a remote shell.
// It creates no services, users, accounts, leases, DHCP listeners or actuators.
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const schema = "cre.jfl.local-hil-presence/1"
const maxPacket = 1024

type Beacon struct {
	Schema string `json:"schema"`
	DeviceID string `json:"device_id"`
	Timestamp int64 `json:"timestamp"`
	Nonce string `json:"nonce"`
	Mac string `json:"mac"`
}

func readKey(path string) ([]byte,error) {
	info,err:=os.Lstat(path)
	if err!=nil {return nil,err}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077!=0 {
		return nil,errors.New("enrollment key requires private regular mode 0600")
	}
	data,err:=os.ReadFile(path)
	if err!=nil {return nil,err}
	if len(data)!=32 {return nil,errors.New("enrollment key must be exactly 32 bytes")}
	return data,nil
}

func validID(id string) bool {
	if len(id)<10 || len(id)>64 {return false}
	for _,c:=range id {
		if !(c>='a'&&c<='z' || c>='0'&&c<='9' || c=='-') {return false}
	}
	return true
}

func canonical(b Beacon) []byte {
    return []byte(strings.Join([]string{
        b.Schema, b.DeviceID, strconv.FormatInt(b.Timestamp,10), b.Nonce, "",
    }, string(rune(10))))
}

func sign(b *Beacon,key []byte) {
	h:=hmac.New(sha256.New,key);h.Write(canonical(*b))
	b.Mac=hex.EncodeToString(h.Sum(nil))
}
func newBeacon(id string,key []byte,now time.Time) (Beacon,error) {
	if !validID(id) {return Beacon{},errors.New("invalid enrollment identifier")}
	var nonce [16]byte
	if _,err:=rand.Read(nonce[:]);err!=nil{return Beacon{},err}
	b:=Beacon{Schema:schema,DeviceID:id,Timestamp:now.Unix(),Nonce:hex.EncodeToString(nonce[:])}
	sign(&b,key)
	return b,nil
}

func verify(dat []byte,id string,key []byte,now time.Time,seen map[string]bool) (Beacon,error) {
	if len(dat)>maxPacket || len(dat)<100 {return Beacon{},errors.New("invalid bounded packet size")}
	var b Beacon
	if err:=json.Unmarshal(dat,&b);err!=nil {return Beacon{},err}
	if b.Schema!=schema || b.DeviceID!=id || !validID(b.DeviceID) {
		return Beacon{},errors.New("unadmitted discovery identity")
	}
	nonce,err:=hex.DecodeString(b.Nonce)
	if err!=nil || len(nonce)!=16 {return Beacon{},errors.New("bad nonce")}
	mac,err:=hex.DecodeString(b.Mac)
	if err!=nil || len(mac)!=sha256.Size {return Beacon{},errors.New("bad MAC format")}
	gap:=now.Unix()-b.Timestamp
	if gap>90 || gap< -90 {return Beacon{},errors.New("timestamp outside freshness window")}
	h:=hmac.New(sha256.New,key);h.Write(canonical(b))
	if !hmac.Equal(h.Sum(nil),mac){return Beacon{},errors.New("MAC verification failed")}
	if seen[b.Nonce] {return Beacon{},errors.New("replayed authenticated message")}
	seen[b.Nonce]=true
	return b,nil
}

func allowedLocal(ip net.IP) bool {
	// Never beacon to a public service, cloud host or uncontrolled broadcast.
	// Explicit RFC1918 or locally administered IPv6 addresses only.
	return ip!=nil && !ip.IsMulticast() && !ip.IsUnspecified() &&
		(ip.IsPrivate() || ip.IsLoopback())
}

func send(id string,key []byte,target string) error {
	host,port,err:=net.SplitHostPort(target)
	if err!=nil{return err}
	ip:=net.ParseIP(host)
	p,err:=strconv.Atoi(port)
	if err!=nil || p<1024 || p>65535 || !allowedLocal(ip){
		return errors.New("controller must be explicit numeric private/loopback IP and unprivileged port")
	}
	addr:=&net.UDPAddr{IP:ip,Port:p}
	conn,err:=net.DialUDP("udp",nil,addr)
	if err!=nil{return err}
	defer conn.Close()
	b,err:=newBeacon(id,key,time.Now())
	if err!=nil{return err}
	raw,err:=json.Marshal(b)
	if err!=nil{return err}
	if len(raw)>maxPacket{return errors.New("message too large")}
	if err:=conn.SetWriteDeadline(time.Now().Add(2*time.Second));err!=nil{return err}
	_,err=conn.Write(raw)
	return err
}

func listen(id string,key []byte,bind string,seconds int,receipt string) error {
	if seconds<1 || seconds>120 {return errors.New("bounded listener seconds must be 1..120")}
	host,port,err:=net.SplitHostPort(bind)
	if err!=nil{return err}
	ip:=net.ParseIP(host)
	p,err:=strconv.Atoi(port)
	if err!=nil || p<1024 || p>65535 || !allowedLocal(ip){
		return errors.New("bind must be explicit numeric local/private IP and unprivileged port")
	}
	if _,err:=os.Lstat(receipt);err==nil {
		return errors.New("will not overwrite existing private receipt")
	} else if !os.IsNotExist(err) {return err}
	conn,err:=net.ListenUDP("udp",&net.UDPAddr{IP:ip,Port:p})
	if err!=nil{return err}
	defer conn.Close()
	deadline:=time.Now().Add(time.Duration(seconds)*time.Second)
	seen:=make(map[string]bool)
	buf:=make([]byte,maxPacket+1)
	for time.Now().Before(deadline){
		if err:=conn.SetReadDeadline(deadline);err!=nil{return err}
		n,from,err:=conn.ReadFromUDP(buf)
		if err!=nil {
			if nerr,ok:=err.(net.Error);ok && nerr.Timeout(){break}
			return err
		}
		if !allowedLocal(from.IP){continue}
		b,err:=verify(buf[:n],id,key,time.Now(),seen)
		if err!=nil {continue}
		result:=map[string]any{
			"schema":schema,"pass":true,
			"status":"ENROLLED_LOCAL_DEVICE_SEEN_READONLY",
			"device_id":b.DeviceID,
			"source_ip":from.IP.String(),
			"received_unix":time.Now().Unix(),
			"credential_disclosed":false,
			"remote_ssh_attempted":false,
			"device_commands_executed":false,
			"hardware_identity_verified":false,
			"physical_boot_qualified":false,
			"safe_automated_actuators_admitted":false,
			"next_gate":"Pinned SSH host key and operator-authorized local read-only actor before action",
		}
		body,err:=json.MarshalIndent(result,"","  ")
		if err!=nil{return err}
		// File path is specified on local owner controller only; no public CI
		// receives LAN traffic or per-device secret.
		f,err:=os.OpenFile(receipt,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
		if err!=nil{return err}
		defer f.Close()
		_,err=f.Write(append(body,byte(10)))
		if err!=nil{return err}
		fmt.Println("JFL_ENROLLED_LAN_DEVICE_SEEN_READONLY")
		return nil
	}
	return errors.New("no authentic enrolled device appeared within bounded observation window")
}

func main(){
	mode:=flag.String("mode","", "send or listen")
	keyPath:=flag.String("key","","local 32-byte private enrollment key (0600)")
	id:=flag.String("id","","owner-assigned pseudonymous device enrollment identifier")
	target:=flag.String("controller","","numeric private IPv4/IPv6 controller IP:port for send")
	bind:=flag.String("bind","","numeric local/private listen IP:port for listen")
	receipt:=flag.String("receipt","","new private local receipt file for listen")
	wait:=flag.Int("window",15,"bounded listening window (1..120 sec)")
	flag.Parse()
	if !validID(*id) {fmt.Fprintln(os.Stderr,"JFL_REFUSED_INVALID_DEVICE_ID");os.Exit(2)}
	key,err:=readKey(*keyPath)
	if err!=nil {fmt.Fprintln(os.Stderr,"JFL_REFUSED_UNENROLLED_PRIVATE_KEY:",err);os.Exit(2)}
	switch strings.TrimSpace(*mode){
	case "send":
		if *target=="" {err=errors.New("missing explicit private controller")}
		if err==nil {err=send(*id,key,*target)}
	case "listen":
		if *bind=="" || *receipt=="" {err=errors.New("missing explicit bind/receipt")}
		if err==nil {err=listen(*id,key,*bind,*wait,*receipt)}
	default: err=errors.New("unsupported read-only mode")
	}
	if err!=nil {fmt.Fprintln(os.Stderr,"JFL_HIL_DISCOVERY_REFUSED:",err);os.Exit(2)}
}
