//go:build linux && (amd64 || arm64)

package admission

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Fixed synthetic child. No external command, path or payload is interpreted.
func TestR05CChild(t *testing.T) {
	mode := os.Getenv("CRE_R05C_FIXED_CHILD")
	if mode == "" {
		return
	}
	if mode != "zero" && mode != "nonzero" && mode != "signal" {
		os.Exit(125)
	}
	if n, err := os.Stdout.Write([]byte("READY\n")); n != 6 || err != nil {
		os.Exit(125)
	}
	var b [1]byte
	if _, err := io.ReadFull(os.Stdin, b[:]); err != nil || b[0] != 1 {
		os.Exit(125)
	}
	if mode == "nonzero" {
		os.Exit(43)
	}
	if mode == "zero" {
		os.Exit(0)
	}
	os.Exit(125)
}

func TestR05CExitVersusReap(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"zero", "nonzero", "signal"} {
		t.Run(mode, func(t *testing.T) {
			inR, inW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer inR.Close()
			defer inW.Close()
			outR, outW, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer outR.Close()
			defer outW.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestR05CChild$")
			cmd.Env = []string{"CRE_R05C_FIXED_CHILD=" + mode, "GORACE=atexit_sleep_ms=0"}
			cmd.Stdin, cmd.Stdout = inR, outW
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waited := false
			defer func() {
				if !waited {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			_ = inR.Close()
			_ = outW.Close()
			if err := outR.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var ready [6]byte
			if _, err := io.ReadFull(outR, ready[:]); err != nil || string(ready[:]) != "READY\n" {
				t.Fatalf("readiness: %q %v", ready, err)
			}
			releaseSent := mode != "signal"
			if releaseSent {
				if n, err := inW.Write([]byte{1}); n != 1 || err != nil {
					t.Fatalf("release write: %d %v", n, err)
				}
			} else if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			_ = inW.Close()
			// No Wait or competing reaper before this bounded observation.
			// A zombie is an exited child, not proof that its parent reaped it.
			path := "/proc/" + strconv.Itoa(cmd.Process.Pid) + "/status"
			deadline := time.Now().Add(3 * time.Second)
			for {
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("owned child observation unavailable: %v", err)
				}
				if strings.Contains(string(raw), "\nState:\tZ ") {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("owned child exit observation deadline")
				}
				time.Sleep(5 * time.Millisecond)
			}
			if cmd.ProcessState != nil {
				t.Fatal("unexpected parent wait before observation")
			}
			waitErr := cmd.Wait()
			waited = true
			ps := cmd.ProcessState
			if ps == nil {
				t.Fatalf("missing wait state: %v", waitErr)
			}
			ws, ok := ps.Sys().(syscall.WaitStatus)
			if !ok {
				t.Fatal("missing native wait status")
			}
			var ee *exec.ExitError
			if mode == "zero" {
				if waitErr != nil || !ps.Exited() || ps.ExitCode() != 0 || !ws.Exited() {
					t.Fatalf("normal zero exit: %v %v", ps, waitErr)
				}
			} else if mode == "nonzero" {
				if !errors.As(waitErr, &ee) || ee.ProcessState != ps || !ps.Exited() || ps.ExitCode() != 43 || !ws.Exited() {
					t.Fatalf("normal nonzero exit: %v %v", ps, waitErr)
				}
			} else if !errors.As(waitErr, &ee) || ee.ProcessState != ps || ps.Exited() || ps.ExitCode() != -1 || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
				t.Fatalf("signal exit: %v %v", ps, waitErr)
			}
			// Secondary parent-side check, not a standalone retirement oracle.
			var repeat syscall.WaitStatus
			if _, err := syscall.Wait4(cmd.Process.Pid, &repeat, syscall.WNOHANG, nil); !errors.Is(err, syscall.ECHILD) {
				t.Fatalf("unexpected second wait: %v", err)
			}
			t.Logf("R05C_LIFECYCLE mode=%s release_sent=%t zombie_before_wait=true reaped=true process_state_exited=%t signaled=%t exit_code=%d", mode, releaseSent, ps.Exited(), ws.Signaled(), ps.ExitCode())
		})
	}
}
