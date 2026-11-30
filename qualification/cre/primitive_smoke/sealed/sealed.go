// Package sealed protects bounded, descriptor-backed immutable input. It does
// not provide confidentiality, arbitrary memory protection, or a sandbox.
package sealed

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
)

const MaxBytes = 65536
const required = 0x0f // SEAL | SHRINK | GROW | WRITE; FUTURE_WRITE alone is insufficient.

// Receipt describes an observation of an owned file handle, not a grant.
type Receipt struct {
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
	Seals  int    `json:"seals"`
}

// New returns a fresh immutable object. The caller owns and must close it.
func New(data []byte) (*os.File, error) {
	if len(data) == 0 || len(data) > MaxBytes {
		return nil, errors.New("sealed input outside size bounds")
	}
	f, err := newFile()
	if err != nil {
		return nil, err
	}
	if _, err = f.WriteAt(data, 0); err == nil {
		err = addSeals(f, required)
	}
	if err == nil {
		_, err = Verify(f, data)
	}
	if err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// Verify checks the actual effective seals and exact expected bytes on the
// same retained handle. No path lookup or mutable-offset read is involved.
func Verify(f *os.File, expected []byte) (Receipt, error) {
	if f == nil || len(expected) == 0 || len(expected) > MaxBytes {
		return Receipt{}, errors.New("invalid sealed input")
	}
	seals, err := getSeals(f)
	if err != nil {
		return Receipt{}, err
	}
	if seals&required != required {
		return Receipt{}, fmt.Errorf("required immutable seals missing: %#x", seals)
	}
	st, err := f.Stat()
	if err != nil {
		return Receipt{}, err
	}
	if !st.Mode().IsRegular() || st.Size() != int64(len(expected)) {
		return Receipt{}, errors.New("sealed input type or length mismatch")
	}
	actual := make([]byte, len(expected))
	if _, err := f.ReadAt(actual, 0); err != nil {
		return Receipt{}, err
	}
	hash := sha256.Sum256(actual)
	if hash != sha256.Sum256(expected) {
		return Receipt{}, errors.New("sealed input digest mismatch")
	}
	return Receipt{Bytes: len(actual), SHA256: hex.EncodeToString(hash[:]), Seals: seals}, nil
}
