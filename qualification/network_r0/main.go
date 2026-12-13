// Network R0 is a public-safe, offline structural preflight.
// It performs no network access, no privileged operations, and no hardware admission.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
)

type Evidence struct {
	State      string `json:"state"`
	CommitSHA  string `json:"commit_sha"`
	ReceiptSHA string `json:"receipt_sha256"`
	Claim      string `json:"claim"`
}

type Network struct {
	Backhaul         string `json:"backhaul"`
	UpstreamDHCP     bool   `json:"upstream_dhcp"`
	APDHCP           bool   `json:"ap_dhcp"`
	APNAT            bool   `json:"ap_nat"`
	SharedLAN        bool   `json:"shared_lan"`
	LoopDetected     bool   `json:"loop_detected"`
	NativeMeshClaim  bool   `json:"native_mesh_claim"`
	IPv6Enabled      bool   `json:"ipv6_enabled"`
	UpstreamIPv6RA   bool   `json:"upstream_ipv6_ra"`
	APIPv6RA         bool   `json:"ap_ipv6_ra"`
}

type Input struct {
	SourceAFunction Evidence `json:"source_a_function"`
	SourceAAP       Evidence `json:"source_a_access_point"`
	SourceBProduct  Evidence `json:"source_b_product"`
	SourceBTopology Evidence `json:"source_b_topology"`
	Candidate       Network  `json:"candidate"`
}

type Result struct {
	StructuralReady       bool     `json:"structural_ready"`
	NetworkCandidateValid bool     `json:"network_candidate_valid"`
	PhysicalQualified     bool     `json:"physical_qualified"`
	NativeMeshQualified   bool     `json:"native_mesh_qualified"`
	FixtureOnly           bool     `json:"fixture_only"`
	Reasons               []string `json:"reasons"`
}

var sha40 = regexp.MustCompile("^[0-9a-f]{40}$")
var sha64 = regexp.MustCompile("^sha256:[0-9a-f]{64}$")

func evidenceFailure(label string, e Evidence) string {
	if e.State != "accepted" {
		return label + ": gate not accepted"
	}
	if !sha40.MatchString(e.CommitSHA) || !sha64.MatchString(e.ReceiptSHA) {
		return label + ": invalid immutable evidence identity"
	}
	if e.Claim != "offline-executed" && e.Claim != "observed" {
		return label + ": source-only or unknown claim is insufficient"
	}
	return ""
}

func evaluate(in Input) Result {
	res := Result{FixtureOnly: true, Reasons: []string{}}
	evidence := []struct {
		name string
		item Evidence
	}{
		{"source_a_function", in.SourceAFunction},
		{"source_a_access_point", in.SourceAAP},
		{"source_b_product", in.SourceBProduct},
		{"source_b_topology", in.SourceBTopology},
	}
	for _, e := range evidence {
		if reason := evidenceFailure(e.name, e.item); reason != "" {
			res.Reasons = append(res.Reasons, reason)
		}
	}
	res.StructuralReady = len(res.Reasons) == 0
	n := in.Candidate
	issues := []string{}
	if n.Backhaul != "ethernet" {
		issues = append(issues, "candidate: only wired backhaul admitted at this gate")
	}
	if !n.UpstreamDHCP || n.APDHCP {
		issues = append(issues, "candidate: upstream-only DHCP invariant violated")
	}
	if n.APNAT || !n.SharedLAN {
		issues = append(issues, "candidate: AP is not a single LAN bridge")
	}
	if n.LoopDetected {
		issues = append(issues, "candidate: layer-2 loop detected")
	}
	if n.NativeMeshClaim {
		issues = append(issues, "candidate: wired roaming is not native mesh membership")
	}
	if n.IPv6Enabled && (!n.UpstreamIPv6RA || n.APIPv6RA) {
		issues = append(issues, "candidate: IPv6 RA authority is not upstream-only")
	}
	res.NetworkCandidateValid = len(issues) == 0
	res.Reasons = append(res.Reasons, issues...)
	sort.Strings(res.Reasons)
	// Execution receipts and structural config checks NEVER grant device/RF,
	// live-network, or proprietary-mesh qualification.
	res.PhysicalQualified = false
	res.NativeMeshQualified = false
	return res
}

func decode(r io.Reader) (Input, error) {
	var in Input
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return in, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return in, fmt.Errorf("trailing JSON or content: %v", err)
	}
	return in, nil
}

func main() {
	path := flag.String("fixture", "", "path to public-safe synthetic input JSON")
	flag.Parse()
	if *path == "" {
		fmt.Fprintln(os.Stderr, "missing -fixture")
		os.Exit(2)
	}
	f, err := os.Open(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot open fixture")
		os.Exit(2)
	}
	defer f.Close()
	in, err := decode(io.LimitReader(f, 1<<20))
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid fixture:", err)
		os.Exit(2)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(evaluate(in)); err != nil {
		os.Exit(2)
	}
}
