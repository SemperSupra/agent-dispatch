// GPU R01: strict, source-scoped UNKNOWN operation -> immutable research case.
// This does not infer a vendor GPU instruction from one observation.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type Event struct {
	Ordinal  int    `json:"ordinal"`
	Vantage  string `json:"vantage"`
	Action   string `json:"action"`
	Observed bool   `json:"observed"`
}
type Failure struct {
	Reason string `json:"reason"`
	Stage  string `json:"stage"`
	Detail string `json:"detail"`
}
type Receipt struct {
	Schema              string   `json:"schema"`
	Source              string   `json:"source"`
	RequestSHA256       string   `json:"request_sha256"`
	Profile             string   `json:"profile"`
	Operation           string   `json:"operation"`
	Backend             string   `json:"backend"`
	Status              string   `json:"status"`
	Executed            bool     `json:"executed"`
	HostAccelerated     bool     `json:"host_accelerated"`
	GuestGPUISAExecuted bool     `json:"guest_gpu_isa_executed"`
	Events              []Event  `json:"events"`
	Failure             *Failure `json:"failure"`
}
type Request struct {
	Schema    string   `json:"schema"`
	Profile   string   `json:"profile"`
	Operation string   `json:"operation"`
	A         []uint32 `json:"a"`
	B         []uint32 `json:"b"`
}
type Case struct {
	Schema           string   `json:"schema"`
	ID               string   `json:"id"`
	Source           string   `json:"source"`
	ReproducerSHA256 string   `json:"reproducer_sha256"`
	Profile          string   `json:"profile"`
	Operation        string   `json:"operation"`
	FailureReason    string   `json:"failure_reason"`
	ObservedScope    string   `json:"observed_scope"`
	State            string   `json:"state"`
	Promoted         bool     `json:"promoted"`
	AutomaticPatch   bool     `json:"automatic_patch"`
	NextExperiments  []string `json:"next_experiments"`
}

func sha(b []byte) string { v := sha256.Sum256(b); return hex.EncodeToString(v[:]) }
func strict(raw []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	var more any
	if d.Decode(&more) != io.EOF {
		return errors.New("trailing JSON values")
	}
	return nil
}
func derive(receiptBytes, requestBytes []byte) (Case, error) {
	var r Receipt
	var q Request
	case0 := Case{}
	if len(receiptBytes) > 65536 || len(requestBytes) > 65536 {
		return case0, errors.New("RESOURCE_OR_SHAPE_DENIED")
	}
	if err := strict(receiptBytes, &r); err != nil {
		return case0, err
	}
	if err := strict(requestBytes, &q); err != nil {
		return case0, err
	}
	if r.Schema != "cre.gpu.translation-receipt/1" || r.Source != "synthetic-ir-not-vendor-driver" || q.Schema != "cre.gpu.semantic-request/1" {
		return case0, errors.New("UNSUPPORTED_SOURCE_OR_SCHEMA")
	}
	if r.RequestSHA256 != sha(requestBytes) || r.Profile != q.Profile || r.Operation != q.Operation {
		return case0, errors.New("REPRODUCER_OR_IDENTITY_MISMATCH")
	}
	if r.Status != "REFUSED" || r.Executed || r.HostAccelerated || r.GuestGPUISAExecuted || r.Failure == nil {
		return case0, errors.New("NOT_A_FAIL_CLOSED_UNKNOWN")
	}
	switch r.Failure.Reason {
	case "UNKNOWN_OPCODE", "UNKNOWN_API", "UNKNOWN_METHOD", "SEMANTIC_MISMATCH":
	default:
		return case0, errors.New("NOT_AN_UNKNOWN_SEMANTIC")
	}
	if len(r.Events) < 2 || len(r.Events) > 100 || r.Events[len(r.Events)-1].Action != "fail-closed:"+r.Failure.Reason || r.Events[len(r.Events)-1].Vantage != "cre.mediation" || !r.Events[len(r.Events)-1].Observed {
		return case0, errors.New("MISSING_TERMINAL_REFUSAL")
	}
	for i, e := range r.Events {
		if e.Ordinal != i {
			return case0, errors.New("EVENT_ORDINAL_GAP")
		}
	}
	// This id intentionally deduplicates exact byte-identical synthetic failures;
	// it is not a physical GPU/driver incidence identifier.
	id := sha([]byte("cre.gpu.unknown-case/1\n" + r.RequestSHA256 + "\n" + r.Failure.Reason))
	return Case{Schema: "cre.gpu.unknown-case/1", ID: id, Source: r.Source, ReproducerSHA256: sha(requestBytes), Profile: q.Profile, Operation: q.Operation, FailureReason: r.Failure.Reason, ObservedScope: "harness-created-synthetic-IR-only", State: "RESEARCH_REQUIRED", Promoted: false, AutomaticPatch: false, NextExperiments: []string{"Pin the exact guest/API/driver/protocol and source rights before claiming a vendor semantic", "Construct independent reference oracle and negative variants", "Implement smallest source-qualified lowering behind a guarded capability flag", "Compare CPU reference, host backend and CRE effect/denial traces", "Admit only tested fidelity, preserve this first-failure artifact"}}, nil
}
func run(args []string) error {
	fs := flag.NewFlagSet("flywheel", flag.ContinueOnError)
	receipt := fs.String("receipt", "", "failed translation receipt")
	repro := fs.String("reproducer", "", "exact captured synthetic input")
	out := fs.String("out", "", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *receipt == "" || *repro == "" || *out == "" {
		return errors.New("--receipt, --reproducer and --out are required")
	}
	rb, err := os.ReadFile(*receipt)
	if err != nil {
		return err
	}
	qb, err := os.ReadFile(*repro)
	if err != nil {
		return err
	}
	c, err := derive(rb, qb)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(*out, "unknown-case.json"), append(data, '\n'), 0644)
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}