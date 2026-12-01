//go:build linux && (amd64 || arm64)

package admission

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"example.invalid/sealed"
)

// These are discriminators of the pinned R04 observer, NOT acceptance tests
// for a corrected observer. No child is launched or released in this test.
// Linux O_PATH is 010000000 on these two architectures.
func TestR04ObserverFlagCounterexample(t *testing.T) {
	const oPath = 0x200000
	anchor := newInput(t)
	ro := reopen(t, anchor, syscall.O_RDONLY)
	meta := reopen(t, anchor, oPath)
	want, err := ro.Stat()
	if err != nil {
		t.Fatal(err)
	}
	st, err := meta.Stat()
	if err != nil || !os.SameFile(want, st) {
		t.Fatalf("owned fixture identities differ: %v", err)
	}
	readFlags := func(f *os.File) (int, uint64) {
		t.Helper()
		raw, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		mode, err := parseMode(string(raw))
		if err != nil {
			t.Fatal(err)
		}
		var full uint64
		count := 0
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "flags:") {
				count++
				full, err = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "flags:")), 8, 64)
				if err != nil {
					t.Fatal(err)
				}
			}
		}
		if count != 1 {
			t.Fatalf("expected one actual kernel flags record, got %d", count)
		}
		return mode, full
	}
	roMode, roFlags := readFlags(ro)
	metaMode, metaFlags := readFlags(meta)
	if roFlags&oPath != 0 || metaFlags&oPath == 0 {
		t.Fatalf("kernel did not produce intended distinct descriptor classes: %#o %#o", roFlags, metaFlags)
	}
	if roMode != syscall.O_RDONLY || metaMode != roMode {
		t.Fatalf("pinned classifier limitation not reproduced: %d %d", roMode, metaMode)
	}
	before, err := sealed.Verify(anchor, data)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := sealed.Verify(ro, data); err != nil || got != before {
		t.Fatalf("readable positive control: %+v %v", got, err)
	}
	if _, err := sealed.Verify(meta, data); err == nil {
		t.Fatal("metadata-only handle unexpectedly passed existing sealed verifier")
	}
	if after, err := sealed.Verify(anchor, data); err != nil || before != after {
		t.Fatalf("retained input changed: %+v %v", after, err)
	}
	t.Logf("R05B_NATIVE_LIMITATION same_object=true ro_flags=%#o metadata_flags=%#o masked_modes_equal=true sealed_verifier_distinguishes=true no_release=true", roFlags, metaFlags)
}

func TestR04ObserverAmbiguousRecordCounterexample(t *testing.T) {
	// Fault-injected text only, not a claim that procfs emits duplicate flags.
	mode, err := parseMode("flags:\t00\nflags:\t01\n")
	if err != nil || mode != syscall.O_RDONLY {
		t.Fatalf("pinned parser limitation not reproduced: %d %v", mode, err)
	}
	if _, err := parseMode("flags:\tinvalid\n"); err == nil {
		t.Fatal("malformed numeric control was accepted")
	}
	t.Log("R05B_SYNTHETIC_LIMITATION contradictory_duplicate_flags_first_wins=true malformed_numeric_rejected=true")
}
