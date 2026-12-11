package main

import (
	"flag"
	"strings"
	"testing"
)

func TestRunPinFlagsRequireCompleteExpectedIdentity(t *testing.T) {
	source := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name  string
		runID string
		args  []string
		valid bool
	}{
		{name: "discovery", runID: "123", valid: true},
		{name: "exact", runID: "123", args: []string{"--source-sha", source, "--run-attempt", "2"}, valid: true},
		{name: "source only", runID: "123", args: []string{"--source-sha", source}},
		{name: "attempt only", runID: "123", args: []string{"--run-attempt", "2"}},
		{name: "explicit empty", runID: "123", args: []string{"--source-sha=", "--run-attempt="}},
		{name: "missing run", args: []string{"--source-sha", source, "--run-attempt", "2"}},
		{name: "invalid attempt", runID: "123", args: []string{"--source-sha", source, "--run-attempt", "0"}},
		{name: "positional before pin", runID: "123", args: []string{"stray", "--source-sha", source, "--run-attempt", "2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flags := flag.NewFlagSet(tc.name, flag.ContinueOnError)
			pin := addRunPinFlags(flags)
			if err := flags.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			if err := pin.validateFlags(flags, tc.runID); (err == nil) != tc.valid {
				t.Fatalf("valid=%v, got %v", tc.valid, err)
			}
		})
	}
}

func TestRunPinRejectsMismatchedReceiptFromSameRun(t *testing.T) {
	receipt, ciphertext, original := armFixture(t)
	pin := runPin{sourceSHA: original.SourceSHA, attempt: original.RunAttempt}
	verified, err := verifyBoundWithPin(receipt, ciphertext, original.RunID, original.Arm, pin)
	if err != nil || !verified.ExpectedRunIdentityMatched ||
		verified.ReceiptTrust != "SELF_REPORTED_UNAUTHENTICATED_NEEDS_NATIVE_RUN_AND_PRIVATE_INGEST" {
		t.Fatalf("unexpected pinned verification: %+v, %v", verified, err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Receipt)
		want string
	}{
		{"other source", func(r *Receipt) { r.SourceSHA = strings.Repeat("b", 40) }, "RUN_SOURCE_SHA_MISMATCH"},
		{"other attempt", func(r *Receipt) { r.RunAttempt = "2" }, "RUN_ATTEMPT_MISMATCH"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := original
			tc.edit(&changed)
			saveReceipt(t, receipt, changed)
			if _, err := verifyBound(receipt, ciphertext, original.RunID, original.Arm); err != nil {
				t.Fatalf("discovery mode must retain unpinned behavior: %v", err)
			}
			result, err := verifyBoundWithPin(receipt, ciphertext, original.RunID, original.Arm, pin)
			if err == nil || err.Error() != tc.want || result.ExpectedRunIdentityMatched || result.CiphertextVerified {
				t.Fatalf("mismatch unexpectedly produced evidence: %+v, %v", result, err)
			}
		})
	}
}
