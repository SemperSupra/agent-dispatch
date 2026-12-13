//go:build linux && (amd64 || arm64)

// Package admission is a bounded qualification candidate for an owner-retained
// sealed input and a single explicit child descriptor. It is not a sandbox,
// grant issuer, or general descriptor-inventory/closure implementation.
package admission

import (
	"errors"
	"os"
	"runtime"
	"syscall"

	"example.invalid/sealed"
)

type gate struct {
	anchor   *os.File
	identity os.FileInfo
	expected []byte
	epoch    uint64
}

// The owning launcher must retain exclusive lifecycle ownership of the handles
// and serialize admission, transfer, and retirement. An epoch is an experimental
// correlation value, not externally authenticated authorization.
func newGate(anchor *os.File, expected []byte, epoch uint64) (*gate, error) {
	if epoch == 0 {
		return nil, errors.New("invalid epoch")
	}
	if _, err := sealed.Verify(anchor, expected); err != nil {
		return nil, err
	}
	st, err := anchor.Stat()
	if err != nil {
		return nil, err
	}
	return &gate{anchor: anchor, identity: st, expected: append([]byte(nil), expected...), epoch: epoch}, nil
}

func access(f *os.File) (int, error) {
	if f == nil {
		return -1, errors.New("missing handle")
	}
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_GETFL, 0)
	runtime.KeepAlive(f)
	if errno != 0 {
		return -1, errno
	}
	return int(flags) & syscall.O_ACCMODE, nil
}

// Admit validates the exact proposed extra-file vector before child creation.
// O_RDWR is allowed ONLY for a fully sealed, exact owned input; sealing is
// independently checked through the existing primitive, not inferred from mode.
func (g *gate) admit(epoch uint64, files []*os.File) (sealed.Receipt, error) {
	if g == nil || epoch != g.epoch || len(files) != 1 || files[0] == nil {
		return sealed.Receipt{}, errors.New("epoch or descriptor vector refused")
	}
	anchor, err := g.anchor.Stat()
	if err != nil || !os.SameFile(anchor, g.identity) {
		return sealed.Receipt{}, errors.New("retained anchor unavailable or changed")
	}
	f := files[0]
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(st, g.identity) {
		return sealed.Receipt{}, errors.New("descriptor identity refused")
	}
	mode, err := access(f)
	if err != nil || (mode != syscall.O_RDONLY && mode != syscall.O_RDWR) {
		return sealed.Receipt{}, errors.New("descriptor access refused")
	}
	receipt, err := sealed.Verify(f, g.expected)
	if err != nil {
		return sealed.Receipt{}, err
	}
	again, err := f.Stat()
	if err != nil || !os.SameFile(st, again) {
		return sealed.Receipt{}, errors.New("descriptor changed during observation")
	}
	return receipt, nil
}
