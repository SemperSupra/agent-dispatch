// SPDX-License-Identifier: MIT
// JFL R12 minimal, source-controlled ARM64 PID1 candidate.
// This is NOT an existing NVIDIA BSP, nor a secure/flash/rollback mechanism.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"sort"
	"syscall"
	"time"
)

const (
	schema  = "cre.jfl.source-controlled-initramfs/1"
	version = "jfl-mvp-r12"
)

func entries(path string) []string {
	nodes, err := os.ReadDir(path)
	if err != nil {
		return []string{}
	}
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		name := n.Name()
		if len(name) < 1 || len(name) > 64 {
			continue
		}
		names = append(names, name)
		if len(names) >= 64 {
			break
		}
	}
	sort.Strings(names)
	return names
}

func writeJSON(record any) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(record); err != nil {
		fmt.Fprintln(os.Stderr, "JFL_INITIALIZATION_DIAGNOSTIC_WRITE_FAILED")
	}
}

func selftest() {
	writeJSON(map[string]any{
		"schema":                        schema,
		"version":                       version,
		"pass":                          runtime.GOOS == "linux" && runtime.GOARCH == "arm64",
		"runtime_os":                    runtime.GOOS,
		"runtime_arch":                  runtime.GOARCH,
		"synthetic_execution_only":      true,
		"physical_jetson_booted":        false,
		"nvidia_firmware_reconstructed": false,
		"real_hardware_accessed":        false,
		"privileged_mounts_executed":    false,
		"network_or_flash_operations":   false,
	})
}

func mountOptional(fs, target string) {
	if err := os.MkdirAll(target, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "JFL_P1_MKDIR_UNAVAILABLE %s\n", target)
		return
	}
	if err := syscall.Mount(fs, target, fs, 0, ""); err != nil {
		fmt.Fprintf(os.Stderr, "JFL_P1_MOUNT_UNAVAILABLE %s %s\n", fs, target)
	}
}

func main() {
	if os.Getenv("JFL_SELFTEST") == "1" {
		selftest()
		return
	}
	if os.Getpid() != 1 {
		fmt.Fprintln(os.Stderr, "JFL_P1_REFUSE_NON_INIT_EXECUTION")
		os.Exit(2)
	}

	// Only the selected owner-controlled boot path may start this PID1.
	// These mounts change the *guest's volatile namespace*, not host firmware,
	// fuses, boot slots or physical flash partitions.
	mountOptional("devtmpfs", "/dev")
	mountOptional("proc", "/proc")
	mountOptional("sysfs", "/sys")
	mountOptional("tmpfs", "/run")
	fmt.Printf("JFL source-controlled PID1 %s (arm64) online\n", version)
	writeJSON(map[string]any{
		"schema":                     schema,
		"version":                    version,
		"physical_jetson_qualified":  false,
		"secure_boot_qualified":      false,
		"rollback_qualified":         false,
		"network_interfaces_seen":    entries("/sys/class/net"),
		"block_devices_seen":         entries("/sys/block"),
		"bootloader_replaced":        false,
		"gpu_firmware_reimplemented": false,
	})

	// Reap any adopted children. The MVP runtime is intentionally idle:
	// no unauthorized network services, shell, flash or reboot actuators.
	for {
		var status syscall.WaitStatus
		_, err := syscall.Wait4(-1, &status, syscall.WNOHANG, nil)
		if err == syscall.ECHILD || err == syscall.EINTR {
			time.Sleep(time.Second)
		} else if err != nil {
			fmt.Fprintln(os.Stderr, "JFL_P1_CHILD_REAP_UNAVAILABLE")
			time.Sleep(time.Second)
		} else {
			time.Sleep(200 * time.Millisecond)
		}
	}
}
