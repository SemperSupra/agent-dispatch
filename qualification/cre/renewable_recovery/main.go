// Fixed source-renewable fixture, on disposable Linux amd64 only.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"example.invalid/sealed"
)

func need(ok bool, message string) {
	if !ok {
		panic(message)
	}
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	need(len(os.Args) == 1, "fixed fixture only")
	temp := os.Getenv("RUNNER_TEMP")
	need(filepath.IsAbs(temp), "absolute runner temp")
	work := filepath.Join(temp, "cre-renewable-work")
	out := filepath.Join(temp, "cre-renewable-evidence")
	raw := filepath.Join(work, "fixture.zip")
	ordinary, err := os.Open(raw)
	must(err)
	defer ordinary.Close()
	st, err := ordinary.Stat()
	must(err)
	need(st.Mode().IsRegular() && st.Size() > 0 && st.Size() <= sealed.MaxBytes, "fixture bounds")
	data, err := io.ReadAll(io.LimitReader(ordinary, sealed.MaxBytes+1))
	must(err)
	need(len(data) == int(st.Size()), "fixture size drift")
	h := sha256.Sum256(data)
	digest := hex.EncodeToString(h[:])
	_, err = sealed.Verify(ordinary, data)
	need(err != nil, "unsealed input admitted")
	f, err := sealed.New(data)
	must(err)
	defer f.Close()
	before, err := sealed.Verify(f, data)
	must(err)
	need(before.Bytes == len(data) && before.SHA256 == digest && before.Seals&15 == 15, "parent pin")
	wrong := append([]byte(nil), data...)
	wrong[0] ^= 1
	_, err = sealed.Verify(f, wrong)
	need(err != nil, "wrong expected bytes admitted")
	ctx, cancel := context.WithTimeout(context.Background(), 420*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "fixture.py", "consume", digest)
	cmd.ExtraFiles = []*os.File{f}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	must(cmd.Run())
	after, err := sealed.Verify(f, data)
	must(err)
	need(after == before, "parent post-runtime pin")
	same, err := os.ReadFile(raw)
	must(err)
	need(sha256.Sum256(same) == h, "original bundle changed")
	must(f.Close())
	_, err = sealed.Verify(f, data)
	need(err != nil, "closed handle admitted")
	receipt := map[string]any{
		"schema": "cre.renewable-recovery-parent/1", "outcome": "PASS",
		"bundle_sha256": digest, "before": before, "after": after,
		"unsealed_refused": true, "wrong_expected_refused": true,
		"original_preserved": true, "closed_refused": true,
		"historical_archive_reused": false,
	}
	dst, err := os.OpenFile(filepath.Join(out, "parent.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(err)
	enc := json.NewEncoder(dst)
	enc.SetIndent("", "  ")
	err = enc.Encode(receipt)
	must(errors.Join(err, dst.Close()))
	fmt.Println("PARENT_NATIVE_SEAL_PASS", digest)
}
