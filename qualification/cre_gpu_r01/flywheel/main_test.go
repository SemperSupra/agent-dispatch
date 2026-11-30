package main

import (
	"encoding/json"
	"testing"
)

func valid() ([]byte, []byte) {
	q := Request{Schema: "cre.gpu.semantic-request/1", Profile: "virtual-nvidia-maxwell", Operation: "cuda.unknown.fastpath", A: []uint32{1}, B: []uint32{2}}
	qb, _ := json.Marshal(q)
	r := Receipt{Schema: "cre.gpu.translation-receipt/1", Source: "synthetic-ir-not-vendor-driver", RequestSHA256: sha(qb), Profile: q.Profile, Operation: q.Operation, Backend: "cpu", Status: "REFUSED", Events: []Event{{Ordinal: 0, Vantage: "harness.ingress", Action: "captured-harness-input", Observed: true}, {Ordinal: 1, Vantage: "cre.mediation", Action: "fail-closed:UNKNOWN_OPCODE", Observed: true}}, Failure: &Failure{Reason: "UNKNOWN_OPCODE", Stage: "decode", Detail: "no supported lowering"}}
	rb, _ := json.Marshal(r)
	return rb, qb
}
func TestCaseAndDedup(t *testing.T) {
	r, q := valid()
	v, err := derive(r, q)
	if err != nil {
		t.Fatal(err)
	}
	w, err := derive(r, q)
	if err != nil {
		t.Fatal(err)
	}
	if v.ID != w.ID || v.Promoted || v.AutomaticPatch || v.ObservedScope != "harness-created-synthetic-IR-only" {
		t.Fatal(v)
	}
}
func TestAdversarial(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Receipt, *[]byte)
	}{
		{"policy-denial-not-unknown", func(r *Receipt, _ *[]byte) {
			r.Failure.Reason = "POLICY_DENIED"
			r.Events[1].Action = "fail-closed:POLICY_DENIED"
		}},
		{"forged-executed", func(r *Receipt, _ *[]byte) { r.Executed = true }},
		{"forged-host", func(r *Receipt, _ *[]byte) { r.HostAccelerated = true }},
		{"forged-gpu-isa", func(r *Receipt, _ *[]byte) { r.GuestGPUISAExecuted = true }},
		{"gap", func(r *Receipt, _ *[]byte) { r.Events[1].Ordinal = 3 }},
		{"missing-terminal", func(r *Receipt, _ *[]byte) { r.Events = r.Events[:1] }},
		{"corrupt-reproducer", func(_ *Receipt, q *[]byte) { *q = append(*q, 'x') }},
		{"wrong-profile", func(r *Receipt, _ *[]byte) { r.Profile = "virtual-other" }},
		{"successful-status", func(r *Receipt, _ *[]byte) { r.Status = "CPU_REFERENCE_EXECUTED" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rb, q := valid()
			var r Receipt
			if err := json.Unmarshal(rb, &r); err != nil {
				t.Fatal(err)
			}
			tc.mutate(&r, &q)
			rb, _ = json.Marshal(r)
			if got, err := derive(rb, q); err == nil {
				t.Fatalf("admitted %s: %+v", tc.name, got)
			}
		})
	}
}