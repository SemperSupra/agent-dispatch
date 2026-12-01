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
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"example.invalid/sealed"
)

// Fixed owned fixture, deliberately separate from arbitrary executable launch.
// It does not interpret a path, data payload, or command supplied by a caller.
const preReleaseFixture = `
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2) return 125;
    if (!strcmp(argv[1], "early_exit")) return 43;
    /* Only the fixed synthetic extra-descriptor negative arm retains fd 4.
       All normal fixtures close surplus descriptors in their own process. */
    int retain_extra = !strcmp(argv[1], "extra");
    int verify_prune = !strcmp(argv[1], "normal_pruned");
    if ((retain_extra || verify_prune) && fcntl(4, F_GETFD) < 0) return 125;
    if (close_range(retain_extra ? 5U : 4U, ~0U, 0) != 0) return 125;
    if (verify_prune && (fcntl(4, F_GETFD) >= 0 || errno != EBADF)) return 125;
    if (!strcmp(argv[1], "missing")) close(3);
    if (strcmp(argv[1], "timeout") &&
        write(STDOUT_FILENO, "READY\n", 6) != 6) return 125;
    char token = 0;
    ssize_t n;
    do { n = read(STDIN_FILENO, &token, 1); } while (n < 0 && errno == EINTR);
    if (n == 0) return 42;
    if (n != 1 || token != 1) return 125;
    const char expected[] = "fixed synthetic sealed workcell input\n";
    char observed[sizeof(expected)-1];
    if (pread(3, observed, sizeof(observed), 0) != (ssize_t)sizeof(observed) ||
        memcmp(expected, observed, sizeof(observed))) return 125;
    int seals = fcntl(3, F_GET_SEALS);
    if (seals < 0 || (seals & 15) != 15) return 125;
    return write(STDOUT_FILENO, "FIXTURE_OK\n", 11) == 11 ? 0 : 125;
}
`

type fdWitness struct {
	info os.FileInfo
	mode int
}

// Read the actual complete descriptor-name set twice at the cooperative
// readiness boundary. Refuse missing/extra descriptors, wrong object/mode,
// or unavailable evidence. The direct child is not reaped until this check
// completes; this is not a general race-free observer for arbitrary targets.
func observeFixtureFDs(pid int, expected []fdWitness) (string, error) {
	prefix := filepath.Join("/proc", strconv.Itoa(pid))
	seen := ""
	for pass := 0; pass < 2; pass++ {
		entries, err := os.ReadDir(filepath.Join(prefix, "fd"))
		if err != nil {
			return "", fmt.Errorf("inventory unavailable: %w", err)
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		seen = strings.Join(names, ",")
		if len(entries) != len(expected) {
			return seen, errors.New("inventory mismatch")
		}
		for i, entry := range entries {
			name := strconv.Itoa(i)
			if entry.Name() != name {
				return seen, errors.New("inventory mismatch")
			}
			info, err := os.Stat(filepath.Join(prefix, "fd", name))
			if err != nil {
				return seen, fmt.Errorf("object unavailable: %w", err)
			}
			if !os.SameFile(info, expected[i].info) {
				return seen, errors.New("object mismatch")
			}
			raw, err := os.ReadFile(filepath.Join(prefix, "fdinfo", name))
			if err != nil {
				return seen, fmt.Errorf("access unavailable: %w", err)
			}
			mode, err := parseMode(string(raw))
			if err != nil || mode != expected[i].mode {
				return seen, errors.New("access mismatch")
			}
		}
	}
	return seen, nil
}

func witness(t *testing.T, f *os.File) fdWitness {
	t.Helper()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	mode, err := access(f)
	if err != nil {
		t.Fatal(err)
	}
	return fdWitness{info, mode}
}

func fixedPipe(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
	return r, w
}

func TestPreReleaseAccounting(t *testing.T) {
	dir := t.TempDir()
	source, exe := filepath.Join(dir, "fixture.c"), filepath.Join(dir, "fixture")
	if err := os.WriteFile(source, []byte(preReleaseFixture), 0600); err != nil {
		t.Fatal(err)
	}
	buildCtx, buildCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer buildCancel()
	if out, err := exec.CommandContext(buildCtx, "cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", source, "-o", exe).CombinedOutput(); err != nil {
		t.Fatalf("fixed fixture build: %v %s", err, out)
	}
	for _, tc := range []struct {
		name      string
		reason    string
		inventory string
		exit      int
	}{
		{"normal_rw", "accepted", "0,1,2,3", 0},
		{"normal_ro", "accepted", "0,1,2,3", 0},
		{"normal_pruned", "accepted", "0,1,2,3", 0},
		{"extra", "inventory mismatch", "0,1,2,3,4", 42},
		{"missing", "inventory mismatch", "0,1,2", 42},
		{"foreign", "object mismatch", "0,1,2,3", 42},
		{"access_mismatch", "access mismatch", "0,1,2,3", 42},
		{"timeout", "readiness deadline", "", 42},
		{"early_exit", "readiness EOF", "", 43},
	} {
		t.Run(tc.name, func(t *testing.T) {
			anchor := newInput(t)
			foreign := newInput(t)
			f := anchor
			if tc.name == "normal_ro" || tc.name == "access_mismatch" {
				f = reopen(t, anchor, syscall.O_RDONLY)
			}
			g, err := newGate(anchor, data, 7)
			if err != nil {
				t.Fatal(err)
			}
			before, err := g.admit(7, []*os.File{f})
			if err != nil {
				t.Fatal(err)
			}
			inR, inW := fixedPipe(t)
			outR, outW := fixedPipe(t)
			expected := []fdWitness{witness(t, inR), witness(t, outW), witness(t, outW), witness(t, f)}
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, tc.name)
			cmd.Env = []string{}
			cmd.Stdin, cmd.Stdout, cmd.Stderr = inR, outW, outW
			cmd.ExtraFiles = []*os.File{f}
			// Explicit test-only launch variations on fresh sealed synthetic
			// objects: normal_pruned must close the known surplus handle.
			if tc.name == "extra" || tc.name == "normal_pruned" {
				cmd.ExtraFiles = append(cmd.ExtraFiles, foreign)
			}
			if tc.name == "foreign" {
				cmd.ExtraFiles[0] = foreign
			}
			if tc.name == "access_mismatch" {
				cmd.ExtraFiles[0] = anchor
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waited := false
			defer func() {
				_ = inW.Close()
				if !waited {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			_ = inR.Close()
			_ = outW.Close()
			reader := bufio.NewReader(outR)
			deadline := 3 * time.Second
			if tc.name == "timeout" {
				deadline = 500 * time.Millisecond
			}
			if err := outR.SetReadDeadline(time.Now().Add(deadline)); err != nil {
				t.Fatal(err)
			}
			line, readErr := reader.ReadString('\n')
			reason, inventory := "", ""
			switch {
			case readErr == nil && line == "READY\n":
				inventory, err = observeFixtureFDs(cmd.Process.Pid, expected)
				if err != nil {
					reason = err.Error()
				} else {
					reason = "accepted"
				}
			case errors.Is(readErr, os.ErrDeadlineExceeded) && line == "":
				reason = "readiness deadline"
			case errors.Is(readErr, io.EOF) && line == "":
				reason = "readiness EOF"
			default:
				reason = "invalid readiness"
			}
			// Only the fully observed fixture can receive the token.
			released := reason == "accepted"
			if released {
				if n, err := inW.Write([]byte{1}); n != 1 || err != nil {
					t.Fatalf("release failed: %d %v", n, err)
				}
			}
			_ = inW.Close()
			if err := outR.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			tail, err := io.ReadAll(reader)
			if err != nil {
				t.Fatalf("fixture output incomplete: %v", err)
			}
			waitErr := cmd.Wait()
			waited = true
			t.Logf("R04_OBSERVATION arm=%s release=%t reason=%q inventory=%q state=%v", tc.name, released, reason, inventory, cmd.ProcessState)
			if cmd.ProcessState == nil || !cmd.ProcessState.Exited() ||
				cmd.ProcessState.ExitCode() != tc.exit || (tc.exit == 0) != (waitErr == nil) {
				t.Fatalf("owned child retirement mismatch: %v %v", cmd.ProcessState, waitErr)
			}
			if reason != tc.reason || inventory != tc.inventory || released != (tc.exit == 0) {
				t.Fatalf("gate result: reason=%q inventory=%q release=%t", reason, inventory, released)
			}
			if (released && string(tail) != "FIXTURE_OK\n") || (!released && len(tail) != 0) {
				t.Fatalf("unexpected fixture effect: %q", tail)
			}
			after, err := sealed.Verify(anchor, data)
			if err != nil || after != before {
				t.Fatalf("retained anchor changed: %+v %v", after, err)
			}
			if _, err := sealed.Verify(foreign, data); err != nil {
				t.Fatal(err)
			}
			operation := "BLOCKED"
			if released {
				operation = "PASS"
			}
			t.Logf("R04_CASE arm=%s operation=%s release=%t retirement=REAPED exit=%d inventory=%q reason=%q sealed_bytes_unchanged=true", tc.name, operation, released, tc.exit, inventory, reason)
		})
	}
}
