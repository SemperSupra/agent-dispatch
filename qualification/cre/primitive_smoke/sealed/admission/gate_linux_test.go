//go:build linux && (amd64 || arm64)

package admission

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"example.invalid/sealed"
)

var data = []byte("fixed synthetic sealed workcell input\n")

func newInput(t *testing.T) *os.File {
	t.Helper()
	f, err := sealed.New(data)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func reopen(t *testing.T, f *os.File, mode int) *os.File {
	t.Helper()
	r, err := os.OpenFile(fmt.Sprintf("/proc/self/fd/%d", f.Fd()), mode, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// No child command is constructed before the owned gate succeeds.
func prepareFixed(ctx context.Context, g *gate, epoch uint64, files []*os.File) (*exec.Cmd, error) {
	if _, err := g.admit(epoch, files); err != nil {
		return nil, err
	}
	c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAdmissionChild$")
	c.Env = []string{"CRE_ADMISSION_TEST_CHILD=1"}
	c.ExtraFiles = []*os.File{files[0]}
	return c, nil
}

func TestRefuseBeforeLaunch(t *testing.T) {
	f := newInput(t)
	g, err := newGate(f, data, 7)
	if err != nil {
		t.Fatal(err)
	}
	foreign := newInput(t)
	wrongMode := reopen(t, f, os.O_WRONLY)
	extra, err := os.CreateTemp(t.TempDir(), "synthetic-extra")
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	closed := reopen(t, f, os.O_RDONLY)
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		epoch uint64
		files []*os.File
	}{
		{"missing", 7, nil},
		{"nil", 7, []*os.File{nil}},
		{"stale_epoch", 6, []*os.File{f}},
		{"future_epoch", 8, []*os.File{f}},
		{"foreign_same_bytes", 7, []*os.File{foreign}},
		{"write_only", 7, []*os.File{wrongMode}},
		{"closed", 7, []*os.File{closed}},
		{"duplicate", 7, []*os.File{f, f}},
		{"extra_writable", 7, []*os.File{f, extra}},
		{"unsealed_wrong_object", 7, []*os.File{extra}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd, err := prepareFixed(context.Background(), g, tc.epoch, tc.files)
			if err == nil || cmd != nil {
				t.Fatalf("unexpected admission: %v", err)
			}
			t.Log("REFUSED_BEFORE_COMMAND")
		})
	}
	t.Run("unsealed_anchor", func(t *testing.T) {
		if _, err := extra.WriteAt(data, 0); err != nil {
			t.Fatal(err)
		}
		if g, err := newGate(extra, data, 7); err == nil || g != nil {
			t.Fatal("unsealed anchor accepted")
		}
	})
	t.Run("wrong_digest", func(t *testing.T) {
		bad := append([]byte(nil), data...)
		bad[0] = 'X'
		if g, err := newGate(f, bad, 7); err == nil || g != nil {
			t.Fatal("wrong digest accepted")
		}
	})
	t.Run("zero_epoch", func(t *testing.T) {
		if g, err := newGate(f, data, 0); err == nil || g != nil {
			t.Fatal("zero epoch accepted")
		}
	})
	t.Run("closed_anchor_retained_alias", func(t *testing.T) {
		anchor := newInput(t)
		alias := reopen(t, anchor, os.O_RDONLY)
		g, err := newGate(anchor, data, 7)
		if err != nil {
			t.Fatal(err)
		}
		if err := anchor.Close(); err != nil {
			t.Fatal(err)
		}
		if cmd, err := prepareFixed(context.Background(), g, 7, []*os.File{alias}); err == nil || cmd != nil {
			t.Fatal("closed anchor accepted")
		}
	})
	if _, err := sealed.Verify(f, data); err != nil {
		t.Fatal(err)
	}
}

func TestNativeAdmittedTransfer(t *testing.T) {
	for _, name := range []string{"sealed_read_write", "sealed_read_only"} {
		t.Run(name, func(t *testing.T) {
			anchor := newInput(t)
			f := anchor
			if name == "sealed_read_only" {
				f = reopen(t, anchor, os.O_RDONLY)
			}
			g, err := newGate(anchor, data, 7)
			if err != nil {
				t.Fatal(err)
			}
			before, err := sealed.Verify(anchor, data)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			cmd, err := prepareFixed(ctx, g, 7, []*os.File{f})
			if err != nil {
				t.Fatal(err)
			}
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waited := false
			defer func() {
				_ = stdin.Close()
				if !waited {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			reader := bufio.NewReader(stdout)
			line, err := reader.ReadString('\n')
			if err != nil || line != "READY\n" {
				t.Fatalf("child gate: %q %v", line, err)
			}
			// Independent parent-side kernel readback while the fixed child
			// is still blocked awaiting the one-byte release token.
			prefix := fmt.Sprintf("/proc/%d", cmd.Process.Pid)
			seen, err := os.Stat(prefix + "/fd/3")
			if err != nil || !os.SameFile(seen, g.identity) {
				t.Fatalf("independent descriptor identity: %v", err)
			}
			flags, err := os.ReadFile(prefix + "/fdinfo/3")
			if err != nil {
				t.Fatal(err)
			}
			mode, err := parseMode(string(flags))
			want, modeErr := access(f)
			if err != nil || modeErr != nil || mode != want {
				t.Fatalf("kernel fd access: %d != %d, %v %v", mode, want, err, modeErr)
			}
			if _, err := stdin.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			_ = stdin.Close()
			out, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			err = cmd.Wait()
			waited = true
			if err != nil || !strings.Contains(string(out), "FIXTURE_OK\n") {
				t.Fatalf("child completion: %v %s", err, out)
			}
			after, err := sealed.Verify(anchor, data)
			if err != nil || after != before {
				t.Fatalf("parent byte/seal oracle: %+v %v", after, err)
			}
			t.Logf("NATIVE_TRANSFER_PASS mode=%d seals=%d bytes=%d sha256=%s parent_identity=true", mode, after.Seals, after.Bytes, after.SHA256)
		})
	}
}

func parseMode(text string) (int, error) {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "flags:") {
			n, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "flags:")), 8, 64)
			return int(n) & syscall.O_ACCMODE, err
		}
	}
	return -1, errors.New("missing fdinfo flags")
}

func TestAdmissionChild(t *testing.T) {
	if os.Getenv("CRE_ADMISSION_TEST_CHILD") != "1" {
		t.Skip("only executed by fixed admission launcher")
	}
	f := os.NewFile(3, "synthetic-admitted")
	defer f.Close()
	fmt.Println("READY")
	var token [1]byte
	if _, err := io.ReadFull(os.Stdin, token[:]); err != nil || token[0] != 1 {
		t.Fatal("gate not released")
	}
	if _, err := sealed.Verify(f, data); err != nil {
		t.Fatal(err)
	}
	if _, err := syscall.Pwrite(3, []byte("X"), 0); !errors.Is(err, syscall.EPERM) && !errors.Is(err, syscall.EBADF) {
		t.Fatalf("immutable descriptor write unexpectedly permitted: %v", err)
	}
	fmt.Println("FIXTURE_OK")
}
