package main

import (
	"reflect"
	"strings"
	"testing"
)

func accepted() Evidence {
	return Evidence{
		State:      "accepted",
		CommitSHA:  strings.Repeat("a", 40),
		ReceiptSHA: "sha256:" + strings.Repeat("b", 64),
		Claim:      "offline-executed",
	}
}

func validInput() Input {
	e := accepted()
	return Input{
		SourceAFunction: e, SourceAAP: e, SourceBProduct: e, SourceBTopology: e,
		Candidate: Network{
			Backhaul: "ethernet", UpstreamDHCP: true, APDHCP: false,
			APNAT: false, SharedLAN: true, LoopDetected: false,
			NativeMeshClaim: false, IPv6Enabled: true,
			UpstreamIPv6RA: true, APIPv6RA: false,
		},
	}
}

func TestStructuralGateNeedsFourAcceptedReceipts(t *testing.T) {
	for _, missing := range []string{"a-function", "a-ap", "b-product", "b-topology"} {
		in := validInput()
		switch missing {
		case "a-function": in.SourceAFunction.State = "pending"
		case "a-ap": in.SourceAAP.State = "pending"
		case "b-product": in.SourceBProduct.State = "pending"
		case "b-topology": in.SourceBTopology.State = "pending"
		}
		got := evaluate(in)
		if got.StructuralReady || len(got.Reasons) != 1 {
			t.Fatalf("missing %s incorrectly passed: %+v", missing, got)
		}
	}
}

func TestStructuralGateDoesNotGrantPhysicalOrNativeMesh(t *testing.T) {
	got := evaluate(validInput())
	if !got.StructuralReady || !got.NetworkCandidateValid {
		t.Fatalf("synthetic well-formed input rejected: %+v", got)
	}
	if got.PhysicalQualified || got.NativeMeshQualified || !got.FixtureOnly {
		t.Fatalf("offline receipt was promoted to hardware truth: %+v", got)
	}
}

func TestRejectUnpinnedOrSourceOnlyClaims(t *testing.T) {
	cases := []struct{ name string; edit func(*Evidence) }{
		{"invalid-source-sha", func(e *Evidence) { e.CommitSHA = "unversioned" }},
		{"invalid-receipt-digest", func(e *Evidence) { e.ReceiptSHA = "sha256:invalid" }},
		{"source-only-not-run", func(e *Evidence) { e.Claim = "source-only" }},
		{"not-accepted", func(e *Evidence) { e.State = "unknown" }},
	}
	for _, tc := range cases {
		in := validInput()
		tc.edit(&in.SourceAFunction)
		out := evaluate(in)
		if out.StructuralReady || len(out.Reasons) == 0 {
			t.Errorf("%s incorrectly accepted", tc.name)
		}
	}
}

func TestFailClosedWiredBridgeNegatives(t *testing.T) {
	cases := []struct{ name string; edit func(*Network) }{
		{"wireless-not-admitted", func(n *Network) { n.Backhaul = "wifi" }},
		{"second-dhcp", func(n *Network) { n.APDHCP = true }},
		{"no-upstream-dhcp", func(n *Network) { n.UpstreamDHCP = false }},
		{"ap-nat", func(n *Network) { n.APNAT = true }},
		{"different-subnet", func(n *Network) { n.SharedLAN = false }},
		{"layer2-loop", func(n *Network) { n.LoopDetected = true }},
		{"false-native-mesh", func(n *Network) { n.NativeMeshClaim = true }},
		{"ipv6-ap-ra", func(n *Network) { n.APIPv6RA = true }},
		{"missing-ipv6-upstream-ra", func(n *Network) { n.UpstreamIPv6RA = false }},
	}
	for _, tc := range cases {
		in := validInput()
		tc.edit(&in.Candidate)
		got := evaluate(in)
		if got.NetworkCandidateValid || len(got.Reasons) == 0 {
			t.Errorf("%s bypassed guard: %+v", tc.name, got)
		}
	}
}

func TestDisabledIPv6DoesNotRequireRouterAdvertisement(t *testing.T) {
	in := validInput()
	in.Candidate.IPv6Enabled = false
	in.Candidate.UpstreamIPv6RA = false
	if !evaluate(in).NetworkCandidateValid {
		t.Fatal("disabled IPv6 should not require upstream RA")
	}
}

func TestUnknownJSONAndTrailingContentRefused(t *testing.T) {
	samples := []string{
		`{"surprise":"field"}`,
		`{} {"another":true}`,
		`{"source_a_function":true}`,
	}
	for _, sample := range samples {
		if _, err := decode(strings.NewReader(sample)); err == nil {
			t.Fatalf("invalid JSON accepted: %s", sample)
		}
	}
}

func TestDeterministicVerdict(t *testing.T) {
	in := validInput()
	in.SourceAFunction.State = "pending"
	in.Candidate.LoopDetected = true
	a, b := evaluate(in), evaluate(in)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("nondeterminism: %+v and %+v", a, b)
	}
	if a.StructuralReady || a.NetworkCandidateValid {
		t.Fatal("mixed invalid controls incorrectly passed")
	}
}
