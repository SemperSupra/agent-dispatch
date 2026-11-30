//go:build linux && amd64

package sealed

import (
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

// The raw ABI is deliberately restricted to Linux amd64.
func newFile() (*os.File, error) {
	name := [12]byte{'s', 'e', 'a', 'l', 'e', 'd', '-', 'i', 'n', 'p', 'u', 't'}
	// memfd_create requires a NUL-terminated name and CLOEXEC | ALLOW_SEALING.
	nulName := append(name[:], 0)
	fd, _, e := syscall.Syscall(319, uintptr(unsafe.Pointer(&nulName[0])), 3, 0)
	runtime.KeepAlive(nulName)
	if e != 0 {
		return nil, e
	}
	return os.NewFile(fd, "sealed-input"), nil
}

func addSeals(f *os.File, mask int) error {
	_, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), 1033, uintptr(mask))
	runtime.KeepAlive(f)
	if e != 0 {
		return e
	}
	return nil
}

func getSeals(f *os.File) (int, error) {
	v, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), 1034, 0)
	runtime.KeepAlive(f)
	if e != 0 {
		return 0, e
	}
	return int(v), nil
}
