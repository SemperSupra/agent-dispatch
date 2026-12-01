//go:build linux && (amd64 || arm64)

package sealed

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

var fixture = []byte("synthetic immutable input\n")

func TestSealedTransfer(t *testing.T) {
	f, err := New(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	before, err := Verify(f, fixture)
	if err != nil || before.Seals&required != required {
		t.Fatalf("before: %+v %v", before, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTransferChild$", "-test.v")
	c.Env = []string{"SEALED_TEST_CHILD=1"}
	c.ExtraFiles = []*os.File{f}
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v %s", err, out)
	}
	t.Logf("actual child: %s", out)
	after, err := Verify(f, fixture)
	if err != nil || after != before {
		t.Fatalf("after: %+v %v", after, err)
	}
	if _, err = Verify(f, []byte("different immutable input\n")); err == nil {
		t.Fatal("wrong expected digest accepted")
	}
	if _, err = Verify(f, nil); err == nil {
		t.Fatal("missing expected bytes accepted")
	}
}

func TestTransferChild(t *testing.T) {
	if os.Getenv("SEALED_TEST_CHILD") != "1" {
		return
	}
	f := os.NewFile(3, "admitted")
	defer f.Close()
	if _, err := Verify(f, fixture); err != nil {
		t.Fatal(err)
	}
	if _, err := syscall.Pwrite(3, []byte("X"), 0); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("direct write: %v", err)
	}
	if m, err := syscall.Mmap(3, 0, len(fixture), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED); !errors.Is(err, syscall.EPERM) {
		if err == nil {
			syscall.Munmap(m)
		}
		t.Fatalf("shared map: %v", err)
	}
	m, err := syscall.Mmap(3, 0, len(fixture), syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	m[0] = 'X'
	if err := syscall.Munmap(m); err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(0); !errors.Is(err, syscall.EPERM) {
		t.Fatalf("truncate: %v", err)
	}
}

func TestIncompleteSealRefused(t *testing.T) {
	for _, mask := range []int{0, 0x10, 0x17} {
		f, err := newFile()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = f.WriteAt(fixture, 0); err != nil {
			f.Close()
			t.Fatal(err)
		}
		if mask != 0 {
			if err = addSeals(f, mask); err != nil {
				f.Close()
				t.Fatal(err)
			}
		}
		if _, err = Verify(f, fixture); err == nil {
			f.Close()
			t.Fatalf("incomplete seal %#x accepted", mask)
		}
		f.Close()
	}
}

func TestInvalidOrClosedInputRefused(t *testing.T) {
	for _, data := range [][]byte{nil, make([]byte, MaxBytes+1)} {
		if f, err := New(data); err == nil {
			f.Close()
			t.Fatal("invalid input accepted")
		}
	}
	f, err := New(fixture)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err = Verify(f, fixture); err == nil {
		t.Fatal("closed handle accepted")
	}
}
