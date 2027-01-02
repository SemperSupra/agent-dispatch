package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKnownFileIdentityAndSymlinkRefusal(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "original")
	if err := os.WriteFile(p, []byte("CRE fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := fileIdentity(p)
	if err != nil || r.Schema != "cre.oci.file-identity/1" || r.Bytes != 12 || len(r.SHA256) != 64 {
		t.Fatalf("wrong identity: %+v %v", r, err)
	}
	if r.Kind != "file-bytes-only-not-provenance" {
		t.Fatal("digest overclaimed origin")
	}
	link := filepath.Join(d, "linked")
	if err := os.Symlink(p, link); err == nil {
		if _, err := fileIdentity(link); err == nil {
			t.Fatal("symlink accepted")
		}
	}
}
func TestMissingEmptyAndOversizeRefuse(t *testing.T) {
	d := t.TempDir()
	for _, p := range []string{filepath.Join(d, "not-found"), d} {
		if _, err := fileIdentity(p); err == nil {
			t.Fatal("non-file accepted")
		}
	}
	p := filepath.Join(d, "empty")
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := fileIdentity(p); err == nil {
		t.Fatal("zero bytes accepted")
	}
	if err := os.Truncate(p, maxBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := fileIdentity(p); err == nil {
		t.Fatal("oversized input accepted")
	}
}
func TestNoSecretsInRefusal(t *testing.T) {
	_, err := fileIdentity("/nonexistent/SECRET-TOKEN")
	if err == nil || strings.Contains(err.Error(), "SECRET-TOKEN") {
		t.Fatal("secret path exposed in refusal")
	}
}
