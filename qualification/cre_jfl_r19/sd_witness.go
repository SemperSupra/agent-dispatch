// SPDX-License-Identifier: MIT
// JFL R19 independent *generic QEMU virt* SD block sensor, NOT Tegra Nano boot.
// Runs as guest PID1. It only MOUNTS synthetic ext4 read-only and reports exact
// file observations to UART; has no network, flash, fuse or mutable actuators.
package main

import (
 "encoding/json"
 "fmt"
 "os"
 "runtime"
 "syscall"
 "time"
)

const schema = "cre.jfl.r19-generic-arm-sd-witness/1"
const sentinel = "JFL_R19_ORIGINAL_SD_MARKER_OK"
const markerPath = "/mnt/jfl-sd/etc/jfl-hil/synthetic-marker"

func mount(kind, dst string) error {
 if err:=os.MkdirAll(dst,0755);err!=nil{return err}
 return syscall.Mount(kind,dst,kind,0,"")
}
func witness() (bool,string) {
 for _,part:=range []struct{fs,dst string}{
  {"devtmpfs","/dev"},{"proc","/proc"},{"sysfs","/sys"},
 } {
  if err:=mount(part.fs,part.dst);err!=nil {return false,"BASE_FS_MOUNT_UNAVAILABLE"}
 }
 if err:=os.MkdirAll("/mnt/jfl-sd",0755);err!=nil{return false,"MOUNTPOINT_UNAVAILABLE"}
 for i:=0;i<20;i++ {
  if _,err:=os.Stat("/dev/vda1");err==nil {break}
  time.Sleep(100*time.Millisecond)
 }
 if _,err:=os.Stat("/dev/vda1");err!=nil{return false,"SD_BLOCK_DEVICE_NOT_PRESENT"}
 if err:=syscall.Mount("/dev/vda1","/mnt/jfl-sd","ext4",
     syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV,"");err!=nil {
     return false,"SD_EXT4_READONLY_MOUNT_FAILED"
 }
 defer syscall.Unmount("/mnt/jfl-sd",syscall.MNT_DETACH)
 b,err:=os.ReadFile(markerPath)
 if err!=nil{return false,"SD_SENTINEL_ABSENT"}
 if string(b)!=sentinel+"\n"{return false,"SD_SENTINEL_MISMATCH"}
 if _,err:=os.Stat("/mnt/jfl-sd/boot/extlinux/extlinux.conf");err!=nil {
   return false,"SD_STOCK_BOOT_CONFIG_NOT_FOUND"
 }
 return true,"SD_READONLY_MARKER_AND_STOCK_BOOT_CONFIG_OBSERVED"
}
func main(){
 // Refuse accidental normal-host invocation; public user-mode selftest is
 // a distinct negative and this binary has no external writable controls.
 if os.Getpid()!=1 || runtime.GOOS!="linux" || runtime.GOARCH!="arm64" {
   fmt.Println("JFL_R19_REFUSE_NON_PID1_OR_WRONG_ISA")
   os.Exit(2)
 }
 found,reason:=witness()
 record:=map[string]any{
   "schema":schema,"found":found,"reason":reason,
   "guest_cpu":"arm64","boot_host":"QEMU_GENERIC_VIRT_NOT_TEGRA",
   "source_open":true,"mount_readonly":true,
   "host_cre_vhe_runtime_attached":false,"physical_jetson_seen":false,
   "nvidia_firmware_executed":false,"flash_fuse_or_network_actuator":false,
 }
 out,_:=json.Marshal(record)
 fmt.Println("JFL_R19_GUEST_SD_WITNESS",string(out))
 // PID 1 remains alive until QEMU runner's external bounded supervisor
 // terminates it; no attempt to power down or reboot a real target.
 for {time.Sleep(time.Second)}
}
