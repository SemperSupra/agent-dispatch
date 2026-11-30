// Fixed public artifact transport. No arbitrary target or importer.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"example.invalid/sealed"
)

const size = 18894
const digest = "508e9fc3e55cc32815b98d76361c046fb87f5188b725fbad3ff6bd1009c45f0a"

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

func pinned(path string) []byte {
	f, err := os.Open(path)
	must(err)
	defer f.Close()
	st, err := f.Stat()
	must(err)
	need(st.Mode().IsRegular() && st.Size() == size, "artifact type or size")
	data, err := io.ReadAll(io.LimitReader(f, size+1))
	must(err)
	h := sha256.Sum256(data)
	need(len(data) == size && hex.EncodeToString(h[:]) == digest, "artifact digest")
	return data
}

func child(f *os.File, limit time.Duration, args ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", args...)
	cmd.ExtraFiles = []*os.File{f}
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	must(cmd.Run())
}

func observed(f *os.File, data []byte) sealed.Receipt {
	r, err := sealed.Verify(f, data)
	must(err)
	need(r.Bytes == size && r.SHA256 == digest && r.Seals&15 == 15, "seal or digest")
	return r
}

func main() {
	need(len(os.Args) == 4, "usage: MODE ZIP METADATA")
	mode, raw, metadata := os.Args[1], os.Args[2], os.Args[3]
	need(mode == "custody" || mode == "runtime", "mode")
	data := pinned(raw)
	// Identical ordinary bytes must not be accepted as sealed input.
	ordinary, err := os.Open(raw)
	must(err)
	_, err = sealed.Verify(ordinary, data)
	must(ordinary.Close())
	need(err != nil, "ordinary unsealed file admitted")
	fmt.Println("unsealed_file_refused PASS")
	f, err := sealed.New(data)
	must(err)
	defer f.Close()
	before := observed(f, data)
	wrong := append([]byte(nil), data...)
	wrong[0] ^= 1
	_, err = sealed.Verify(f, wrong)
	need(err != nil, "wrong expected digest admitted")
	fmt.Println("wrong_digest_refused PASS")
	child(f, 15*time.Second, "witness.py")
	need(observed(f, data) == before, "mutated by witness")
	fmt.Println("after_witness_pin PASS")
	// The existing fixed consumer validates provider metadata and actual bytes
	// on this inherited descriptor. It never uses the original mutable path.
	child(f, 420*time.Second, "../r7_consumer/replay.py", mode, "/proc/self/fd/3", metadata)
	need(observed(f, data) == before, "mutated by consumer")
	fmt.Println("after_consumer_pin PASS")
	_ = pinned(raw)
	fmt.Println("original_archive_preserved PASS")
	must(f.Close())
	_, err = sealed.Verify(f, data)
	need(err != nil, "closed handle admitted")
	fmt.Println("owned_handle_closed PASS")
	out := map[string]any{"mode": mode, "outcome": "PASS", "seal_observation": before,
		"scope": "immutable fixed archive descriptor transport; existing recovery consumer"}
	must(json.NewEncoder(os.Stdout).Encode(out))
}
