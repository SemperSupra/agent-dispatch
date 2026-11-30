// SPDX-License-Identifier: MIT
// JFL R20 disk-root PID1. It is intentionally not an initramfs bootstrapper.
// The GNU GPL kernel must have already mounted the ext4 root from the attached
// virtual block device before this source-compiled AArch64 PID1 can run.
// No guest mounts, network, bootloader updates, flash, fuse or reboot.
package main

import (
 "encoding/json"
 "fmt"
 "os"
 "runtime"
 "strings"
 "time"
)

const schema = "cre.jfl.r20-disk-root-pid1/1"
const good = "JFL_R19_ORIGINAL_SD_MARKER_OK"
const marker = "JFL_R20_DISK_ROOT_PID1"

func readBounded(path string,limit int) (string,error) {
 fd,err:=os.Open(path)
 if err!=nil{return "",err}
 defer fd.Close()
 buf:=make([]byte,limit+1)
 n,err:=fd.Read(buf)
 if err!=nil && err.Error()!="EOF"{return "",err}
 if n>limit{return "",fmt.Errorf("file exceeds bounded read")}
 return string(buf[:n]),nil
}
func main() {
 if runtime.GOOS!="linux" || runtime.GOARCH!="arm64" || os.Getpid()!=1 {
  fmt.Println("JFL_R20_REFUSED_NOT_ARM64_PID1")
  os.Exit(2)
 }
 data,err:=readBounded("/etc/jfl-hil/synthetic-marker",256)
 boot,bootErr:=readBounded("/boot/extlinux/extlinux.conf",1024)
 found:=err==nil && data==good+"\n" &&
   bootErr==nil && strings.Contains(boot,"DEFAULT synthetic-only")
 reason:="SD_SOURCE_MARKER_AND_BOOT_CONFIG_OBSERVED"
 if err!=nil {reason="SD_SOURCE_MARKER_ABSENT"
 } else if data!=good+"\n" {reason="SD_SOURCE_MARKER_CORRUPTED"
 } else if bootErr!=nil {reason="SD_BOOT_CONFIG_ABSENT"
 } else if !strings.Contains(boot,"DEFAULT synthetic-only"){reason="SD_BOOT_CONFIG_MISMATCH"}
 event:=map[string]any{
  "schema":schema,"found":found,"reason":reason,
  "process_id":os.Getpid(),
  "guest_source":"ORIGINAL_AARCH64_GO_PID1",
  "root_fstype":"INFERRED_EXT4_FROM_EXTERNAL_KERNEL_LOG",
  "source_marker_readonly":true,
  "boot_config_readonly":true,
  "guest_rootfs_from_kernel":"CLAIM_REQUIRES_INDEPENDENT_HOST_UART_VALIDATION",
  "physical_jetson_booted":false,"actual_tegra_sdmmc":false,
  "nvidia_vendor_firmware":false,"cre_vhe_runtime_connected":false,
  "firmware_flash_fuse_or_network":false,
 }
 raw,_:=json.Marshal(event)
 fmt.Println(marker,string(raw))
 // Keep PID1 alive for the external host's bounded observation and retirement.
 for {time.Sleep(time.Second)}
}
