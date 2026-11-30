// SPDX-License-Identifier: MIT
// cre-oci is a minimal stateless source/evidence inspection CLI.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

const maxBytes int64 = 128 << 20

type Identity struct {
	Schema string `json:"schema"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
	Kind   string `json:"kind"`
}

func fileIdentity(path string) (Identity, error) {
	out := Identity{}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > maxBytes {
		return out, errors.New("input must be a bounded regular non-symlink file")
	}
	fd, err := os.Open(path)
	if err != nil {
		return out, errors.New("input cannot be opened")
	}
	defer fd.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(fd, maxBytes+1))
	if err != nil || n != st.Size() {
		return out, errors.New("input changed or could not be read")
	}
	return Identity{Schema: "cre.oci.file-identity/1", Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil)), Kind: "file-bytes-only-not-provenance"}, nil
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 || (len(args) == 1 && args[0] == "describe") {
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"schema": "cre.oci.capabilities/1",
			"product": "instrumented-runtime",
			"capabilities": []string{"describe", "file-sha256"},
			"execution": "read-only-stateless-cli",
			"native_cre_workspace": "NOT_CONNECTED",
			"physical_cpu": "NOT_ESTABLISHED",
			"effects": "NONE",
			"authorization": "NO_TARGET_ACTUATION",
		})
		return
	}
	if len(args) == 2 && args[0] == "sha256" {
		res, err := fileIdentity(args[1])
		if err == nil {
			_ = json.NewEncoder(os.Stdout).Encode(res)
			return
		}
	}
	fmt.Fprintln(os.Stderr, "refused: expected describe or sha256 <bounded-regular-file>")
	os.Exit(2)
}
