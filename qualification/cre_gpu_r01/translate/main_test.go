package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func request(op string) []byte {
	v := SemanticRequest{Schema: inputSchema, Profile: "virtual-nvidia-maxwell", Operation: op, A: []uint32{0, 1, 4294967295, 77}, B: []uint32{0, 2, 2, 99}}
	raw, _ := json.Marshal(v)
	return raw
}
func TestCPUAndShader(t *testing.T) {
	raw := request("vecadd.u32")
	req, err := parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	cpu, _ := execute(req, raw, "cpu", false, 4096)
	if cpu.Status != "CPU_REFERENCE_EXECUTED" || !cpu.Executed || cpu.HostAccelerated || cpu.GuestGPUISAExecuted {
		t.Fatalf("bad CPU grade: %+v", cpu)
	}
	want := []uint32{0, 3, 1, 176}
	for i, v := range want {
		if cpu.Result[i] != v {
			t.Fatalf("%d != %d", cpu.Result[i], v)
		}
	}
	if len(cpu.Events) < 4 || cpu.ResultSHA256 != digest(encodeOutput(want)) {
		t.Fatalf("missing evidence")
	}
	glsl, generated := execute(req, raw, "glsl", false, 4096)
	if glsl.Status != "SHADER_SOURCE_EMITTED_NOT_EXECUTED" || glsl.Executed || glsl.HostAccelerated || len(generated) == 0 || glsl.ShaderSHA256 != digest(generated) {
		t.Fatalf("bad shader grade %+v", glsl)
	}
	if !bytes.Contains(generated, []byte("gl_GlobalInvocationID.x")) {
		t.Fatal("wrong source")
	}
}
func TestUnknownAndAdmission(t *testing.T) {
	cases := []struct {
		name    string
		change  func(*SemanticRequest)
		backend string
		deny    bool
		budget  int
		want    string
	}{
		{"unknown-operation", func(r *SemanticRequest) { r.Operation = "cuda.unknown.fastpath" }, "cpu", false, 4096, "UNKNOWN_OPCODE"},
		{"bad-profile", func(r *SemanticRequest) { r.Profile = "virtual-unknown" }, "cpu", false, 4096, "UNSUPPORTED_PROFILE"},
		{"deny", func(r *SemanticRequest) {}, "cpu", true, 4096, "POLICY_DENIED"},
		{"budget", func(r *SemanticRequest) {}, "cpu", false, 2, "RESOURCE_OR_SHAPE_DENIED"},
		{"shape", func(r *SemanticRequest) { r.B = r.B[:1] }, "cpu", false, 4096, "RESOURCE_OR_SHAPE_DENIED"},
		{"backend", func(r *SemanticRequest) {}, "cuda", false, 4096, "UNSUPPORTED_BACKEND"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := parse(request("vecadd.u32"))
			tc.change(&r)
			raw, _ := json.Marshal(r)
			v, _ := execute(r, raw, tc.backend, tc.deny, tc.budget)
			if v.Failure == nil || v.Failure.Reason != tc.want || v.Executed || v.HostAccelerated {
				t.Fatalf("not fail-closed: %+v", v)
			}
		})
	}
}
func TestMalformedAndFrozenReceipt(t *testing.T) {
	if _, err := parse(append(request("vecadd.u32"), []byte(" {}")...)); err == nil {
		t.Fatal("trailing value accepted")
	}
	if _, err := parse([]byte(`{"schema":"cre.gpu.semantic-request/1","surprise":true}`)); err == nil {
		t.Fatal("unknown property accepted")
	}
	dir := t.TempDir()
	input := filepath.Join(dir, "input.json")
	out := filepath.Join(dir, "out")
	if err := os.WriteFile(input, request("unknown.method"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--request", input, "--out", out, "--backend", "cpu"}); err == nil {
		t.Fatal("unknown method did not fail")
	}
	receipt, err := os.ReadFile(filepath.Join(out, "receipt.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(receipt), "UNKNOWN_OPCODE") {
		t.Fatal("missing reason")
	}
	replica, err := os.ReadFile(filepath.Join(out, "synthetic-reproducer.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(replica, request("unknown.method")) {
		t.Fatal("reproducer drift")
	}
}