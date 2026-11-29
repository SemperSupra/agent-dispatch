//go:build windows

package nativeissuer

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

// Unexported Windows Job Object cleanup primitive. NOT an actuator or issuer.
// Existing-PID assignment is only safe for a blocked, test-only subprocess.
type ownedJob struct{ handle syscall.Handle }

const (
	jobObjectExtendedLimitInformation = 9
	jobObjectLimitKillOnJobClose = 0x00002000
	processSetQuota = 0x0100
	processTerminate = 0x0001
	processQueryLimitedInformation = 0x1000
)

type jobBasicLimits struct {
	perProcessUserTimeLimit int64
	perJobUserTimeLimit int64
	limitFlags uint32
	minimumWorkingSetSize uintptr
	maximumWorkingSetSize uintptr
	activeProcessLimit uint32
	affinity uintptr
	priorityClass uint32
	schedulingClass uint32
}
type jobIOCounters struct {
	readOperationCount uint64
	writeOperationCount uint64
	otherOperationCount uint64
	readTransferCount uint64
	writeTransferCount uint64
	otherTransferCount uint64
}
type jobExtendedLimits struct {
	basic jobBasicLimits
	io jobIOCounters
	processMemoryLimit uintptr
	jobMemoryLimit uintptr
	peakProcessMemoryUsed uintptr
	peakJobMemoryUsed uintptr
}
var (
	jobKernel32 = syscall.NewLazyDLL("kernel32.dll")
	jobCreate = jobKernel32.NewProc("CreateJobObjectW")
	jobSetInfo = jobKernel32.NewProc("SetInformationJobObject")
	jobAssign = jobKernel32.NewProc("AssignProcessToJobObject")
	jobTerminate = jobKernel32.NewProc("TerminateJobObject")
)
func ownedJobError(operation string, err error) error {
	if err == nil || errors.Is(err, syscall.Errno(0)) {
		return fmt.Errorf("%s: WINDOWS_JOB_OBJECT_OPERATION_FAILED", operation)
	}
	return fmt.Errorf("%s: %w", operation, err)
}
func newOwnedJob() (*ownedJob, error) {
	value, _, err := jobCreate.Call(0, 0)
	if value == 0 { return nil, ownedJobError("create", err) }
	job := &ownedJob{handle: syscall.Handle(value)}
	info := jobExtendedLimits{}
	info.basic.limitFlags = jobObjectLimitKillOnJobClose
	ok, _, setErr := jobSetInfo.Call(uintptr(job.handle), jobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	if ok == 0 {
		_ = job.close()
		return nil, ownedJobError("set-kill-on-close", setErr)
	}
	return job, nil
}
// Not safe for production process launch. Test caller must hold a trusted
// startup barrier until this OS assignment succeeds or fail closed.
func (j *ownedJob) assignBlockedTestPID(pid int) error {
	if j == nil || j.handle == 0 || pid <= 0 { return ErrDenied }
	proc, err := syscall.OpenProcess(processSetQuota|processTerminate|processQueryLimitedInformation, false, uint32(pid))
	if err != nil { return ownedJobError("open", err) }
	defer syscall.CloseHandle(proc)
	ok, _, assignErr := jobAssign.Call(uintptr(j.handle), uintptr(proc))
	if ok == 0 { return ownedJobError("assign", assignErr) }
	return nil
}
// Closing the final Job Object handle terminates the owned process tree.
func (j *ownedJob) close() error {
	if j == nil || j.handle == 0 { return ErrDenied }
	h := j.handle
	j.handle = 0
	return syscall.CloseHandle(h)
}

// terminateOwnedTree is a Windows-only primitive for explicit job termination.
// It is not wired to the reference issuer or a native desktop actuator.
// Caller must own the job handle lifecycle and serialize close/termination;
// a future protected issuer must enforce bounded cancellation independently
// of any callback holding the Authority mutex.
func (j *ownedJob) terminateOwnedTree(exitCode uint32) error {
	if j == nil || j.handle == 0 { return ErrDenied }
	ok, _, err := jobTerminate.Call(uintptr(j.handle), uintptr(exitCode))
	if ok == 0 { return ownedJobError("terminate", err) }
	return nil
}
