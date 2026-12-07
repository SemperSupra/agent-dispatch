package journal

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"strings"
	"testing"
)

type bindingBudgetMeter struct {
	io.Reader
	read int
}

func (m *bindingBudgetMeter) Read(p []byte) (int, error) {
	n, err := m.Reader.Read(p)
	m.read += n
	return n, err
}

type bindingBudgetError struct{}

func (bindingBudgetError) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestBindingPinnedReadBudget(t *testing.T) {
	ref := func(data string) ArtifactRef {
		return ArtifactRef{Scope: Scope{"run", "branch", "file", "observer"}, Occurrence: "one", SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(data))), Size: U64(len(data))}
	}
	one, empty, three := ref("a"), ref(""), ref("abc")
	foreign := one
	foreign.Occurrence = "other"
	oversize := one
	oversize.Size = MaxSourceBytes + 1
	wrongSize := three
	wrongSize.Size++
	cases := []struct {
		name   string
		claim  ArtifactRef
		pin    *ArtifactRef
		reader io.Reader
		want   BindingStatus
		budget int
	}{
		{"exact", three, &three, strings.NewReader("abc"), RetainedByteMatch, 3},
		{"empty", empty, &empty, strings.NewReader(""), RetainedByteMatch, 0},
		{"short", three, &three, strings.NewReader("ab"), BindingRefused, 2},
		{"wrong-digest", three, &three, strings.NewReader("abd"), BindingRefused, 3},
		{"suffix", three, &three, strings.NewReader("abcx"), BindingRefused, 4},
		{"long-suffix", one, &one, bytes.NewReader(bytes.Repeat([]byte("a"), 4<<20)), BindingRefused, 2},
		{"empty-long-suffix", empty, &empty, strings.NewReader(strings.Repeat("a", 4096)), BindingRefused, 1},
		{"same-digest-wrong-size", wrongSize, &wrongSize, strings.NewReader("abc"), BindingRefused, 3},
		{"no-pin", one, nil, strings.NewReader("a"), NoIndependentPin, 0},
		{"foreign-occurrence", one, &foreign, strings.NewReader("a"), BindingRefused, 0},
		{"oversized-pin", oversize, &oversize, strings.NewReader("a"), BindingRefused, 0},
		{"stream-error-at-eof", three, &three, io.MultiReader(strings.NewReader("abc"), bindingBudgetError{}), BindingRefused, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			meter := &bindingBudgetMeter{Reader: tc.reader}
			status, err := VerifyRetainedArtifact(meter, tc.claim, tc.pin)
			if status != tc.want || (err != nil) != (tc.want == BindingRefused) || meter.read != tc.budget {
				t.Fatalf("status=%s err=%v read=%d; want status=%s read=%d", status, err, meter.read, tc.want, tc.budget)
			}
		})
	}
}
