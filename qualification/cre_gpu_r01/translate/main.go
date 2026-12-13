// GPU R01: bounded, synthetic semantic IR -> CPU oracle / Vulkan shader source.
// This does not implement a vendor CUDA driver, Maxwell SASS, or physical GPU.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const inputSchema = "cre.gpu.semantic-request/1"
const resultSchema = "cre.gpu.translation-receipt/1"
const maxBytes = 65536

// SemanticRequest is a deliberately small, original test IR. Profile is a
// guest-visible label, NOT a claim that a real vendor driver will run.
type SemanticRequest struct {
	Schema    string   `json:"schema"`
	Profile   string   `json:"profile"`
	Operation string   `json:"operation"`
	A         []uint32 `json:"a"`
	B         []uint32 `json:"b"`
}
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
	Profile             string   `json:"profile,omitempty"`
	Operation           string   `json:"operation,omitempty"`
	Backend             string   `json:"backend"`
	Status              string   `json:"status"`
	Executed            bool     `json:"executed"`
	HostAccelerated     bool     `json:"host_accelerated"`
	GuestGPUISAExecuted bool     `json:"guest_gpu_isa_executed"`
	Result              []uint32 `json:"result,omitempty"`
	ResultSHA256        string   `json:"result_sha256,omitempty"`
	ShaderSHA256        string   `json:"shader_sha256,omitempty"`
	Events              []Event  `json:"events"`
	Failure             *Failure `json:"failure,omitempty"`
}

func digest(p []byte) string { h := sha256.Sum256(p); return hex.EncodeToString(h[:]) }
func event(r *Receipt, v, action string, observed bool) {
	r.Events = append(r.Events, Event{Ordinal: len(r.Events), Vantage: v, Action: action, Observed: observed})
}
func reject(r *Receipt, reason, stage, detail string) {
	r.Status = "REFUSED"
	r.Failure = &Failure{Reason: reason, Stage: stage, Detail: detail}
	event(r, "cre.mediation", "fail-closed:"+reason, true)
}
func parse(raw []byte) (SemanticRequest, error) {
	var req SemanticRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return req, errors.New("trailing JSON values")
	}
	return req, nil
}
func encodeOutput(values []uint32) []byte {
	raw := make([]byte, len(values)*4)
	for i, v := range values {
		binary.LittleEndian.PutUint32(raw[i*4:], v)
	}
	return raw
}
func shader() string {
	// Only this semantic instruction is compiled. No guest addresses or user
	// supplied code enter the shader. Hosts enforce independent admission.
	return `#version 450
layout(local_size_x = 64) in;
layout(set=0, binding=0, std430) readonly buffer BufA { uint a[]; };
layout(set=0, binding=1, std430) readonly buffer BufB { uint b[]; };
layout(set=0, binding=2, std430) writeonly buffer BufO { uint outv[]; };
layout(push_constant) uniform Args { uint count; } pc;
void main() {
    uint i = gl_GlobalInvocationID.x;
    if (i < pc.count) outv[i] = a[i] + b[i];
}
`
}
func execute(req SemanticRequest, raw []byte, backend string, deny bool, maxElements int) (Receipt, []byte) {
	r := Receipt{Schema: resultSchema, Source: "synthetic-ir-not-vendor-driver", RequestSHA256: digest(raw), Profile: req.Profile, Operation: req.Operation, Backend: backend, Status: "REFUSED", Events: []Event{}}
	event(&r, "harness.ingress", "captured-harness-input", true)
	if deny {
		reject(&r, "POLICY_DENIED", "admission", "CRE policy denied before compilation/dispatch")
		return r, nil
	}
	if req.Schema != inputSchema {
		reject(&r, "INVALID_SCHEMA", "decode", "unsupported schema")
		return r, nil
	}
	switch req.Profile {
	case "virtual-nvidia-maxwell", "virtual-amd-gfx", "virtual-intel-xe":
	default:
		reject(&r, "UNSUPPORTED_PROFILE", "decode", "profile not admitted")
		return r, nil
	}
	if req.Operation != "vecadd.u32" {
		reject(&r, "UNKNOWN_OPCODE", "decode", "operation has no admitted semantic lowering")
		return r, nil
	}
	if len(req.A) < 1 || len(req.A) != len(req.B) || len(req.A) > maxElements || maxElements <= 0 || maxElements > 4096 {
		reject(&r, "RESOURCE_OR_SHAPE_DENIED", "cre.protection", "length/budget mismatch")
		return r, nil
	}
	event(&r, "cre.protection", "bounded-copy-only-no-guest-host-pointer", true)
	if backend == "glsl" {
		src := []byte(shader())
		r.ShaderSHA256 = digest(src)
		r.Status = "SHADER_SOURCE_EMITTED_NOT_EXECUTED"
		event(&r, "semantic.compiler", "generated-glsl-source-not-compiled", true)
		event(&r, "host.device", "GPU-acceleration-not-observed", false)
		return r, src
	}
	if backend != "cpu" {
		reject(&r, "UNSUPPORTED_BACKEND", "admission", "unknown backend")
		return r, nil
	}
	event(&r, "cre.mediation", "approved-cpu-reference-dispatch", true)
	values := make([]uint32, len(req.A))
	for i := range values {
		values[i] = req.A[i] + req.B[i]
	}
	r.Result = values
	r.ResultSHA256 = digest(encodeOutput(values))
	r.Executed = true
	r.Status = "CPU_REFERENCE_EXECUTED"
	event(&r, "cpu.reference", "bounded-vector-operations-executed", true)
	event(&r, "cre.readback", "host-output-copied-and-hashed", true)
	return r, nil
}
func writeJSON(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0644)
}
func run(args []string) error {
	fs := flag.NewFlagSet("gpu-translate", flag.ContinueOnError)
	input := fs.String("request", "", "path to synthetic IR JSON")
	out := fs.String("out", "", "evidence output directory")
	backend := fs.String("backend", "cpu", "cpu or glsl source emission")
	deny := fs.Bool("deny", false, "deny at CRE mediation boundary")
	budget := fs.Int("max-elements", 4096, "maximum permitted vector elements (<=4096)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *input == "" || *out == "" {
		return errors.New("--request and --out are required")
	}
	f, err := os.Open(*input)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0755); err != nil {
		return err
	}
	var r Receipt
	var generated []byte
	if len(raw) > maxBytes {
		r = Receipt{Schema: resultSchema, Source: "synthetic-ir-not-vendor-driver", RequestSHA256: digest(raw), Backend: *backend, Events: []Event{}}
		event(&r, "harness.ingress", "input-too-large", true)
		reject(&r, "RESOURCE_OR_SHAPE_DENIED", "cre.protection", "input bytes over limit")
	} else if req, err := parse(raw); err != nil {
		r = Receipt{Schema: resultSchema, Source: "synthetic-ir-not-vendor-driver", RequestSHA256: digest(raw), Backend: *backend, Events: []Event{}}
		event(&r, "harness.ingress", "invalid-json", true)
		reject(&r, "INVALID_JSON", "decode", "malformed or unexpected request fields")
	} else {
		r, generated = execute(req, raw, *backend, *deny, *budget)
	}
	if len(generated) > 0 {
		if err := os.WriteFile(filepath.Join(*out, "shader.comp"), generated, 0644); err != nil {
			return err
		}
	}
	if err := writeJSON(filepath.Join(*out, "receipt.json"), r); err != nil {
		return err
	}
	if r.Failure != nil {
		// Preserve the request for reproducible synthetic RDT&E only. Production
		// captured input requires privacy/licensing screening before publication.
		if err := os.WriteFile(filepath.Join(*out, "synthetic-reproducer.json"), raw, 0600); err != nil {
			return err
		}
		return fmt.Errorf("%s: %s", r.Failure.Reason, r.Failure.Stage)
	}
	return nil
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}