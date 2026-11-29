package nativeissuer

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
)

// The standalone witness supplies only the shared error sentinel. The three
// Windows Job Object source files are copied unchanged from the reviewed patch.
var ErrDenied = errors.New("denied")

func TestOwnedWindowsJobDrain(t *testing.T) {
	if os.Getenv("WINBOT_PUBLIC_DRAIN_CHILD") == "1" {
		var gate [1]byte
		_, _ = os.Stdin.Read(gate[:])
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	job, err := newOwnedJob()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := job.close(); err != nil {
			t.Errorf("close owned job: %v", err)
		}
	}()

	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOwnedWindowsJobDrain$")
	child.Env = append(os.Environ(), "WINBOT_PUBLIC_DRAIN_CHILD=1")
	gate, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Close()
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()

	if err := job.assignBlockedTestPID(child.Process.Pid); err != nil {
		t.Fatal(err)
	}
	count, err := job.activeProcessCount()
	if err != nil || count != 1 {
		t.Fatalf("pre-stop active count=%d err=%v", count, err)
	}
	expired, stopExpired := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer stopExpired()
	if err := job.verifyDrain(expired, time.Millisecond); !errors.Is(err, errDrainUnknown) {
		t.Fatalf("expired witness accepted: %v", err)
	}
	if err := job.terminateOwnedTree(1); err != nil {
		t.Fatal(err)
	}
	drain, stopDrain := context.WithTimeout(ctx, 5*time.Second)
	defer stopDrain()
	if err := job.verifyDrain(drain, 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	err = child.Wait()
	waited = true
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("expected owned child termination with exit 1, got %v", err)
	}
	t.Log("WINBOT_JOB_DRAIN_PASS: kernel drain and owned child exit observed")
}
