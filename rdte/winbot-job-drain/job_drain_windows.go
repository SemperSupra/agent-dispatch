//go:build windows

package nativeissuer

import (
	"syscall"
	"unsafe"
)

// Caller must exclusively own the job handle and fence all new assignments.
// Zero active processes is a point-in-time witness, not a termination request.
type jobAccounting struct {
	TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime int64
	TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses     uint32
}

var queryJobAccounting = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryInformationJobObject")

func (j *ownedJob) activeProcessCount() (uint32, error) {
	if j == nil || j.handle == 0 {
		return 0, ErrDenied
	}
	var info jobAccounting
	ok, _, err := queryJobAccounting.Call(uintptr(j.handle), 1, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info), 0)
	if ok == 0 {
		return 0, ownedJobError("query-accounting", err)
	}
	return info.ActiveProcesses, nil
}
