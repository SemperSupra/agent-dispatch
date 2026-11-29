//go:build windows

package nativeissuer

import (
	"context"
	"errors"
	"time"
)

var errDrainUnknown = errors.New("owned job drain unknown")

// Caller must fence assignments and retain exclusive handle ownership.
// Context bounds polling, not the duration of a synchronous Windows syscall.
// Any error means UNKNOWN; caller must retain custody and quarantine.
func (j *ownedJob) verifyDrain(ctx context.Context, interval time.Duration) error {
	if ctx == nil || interval <= 0 {
		return errDrainUnknown
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		return errDrainUnknown
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return errDrainUnknown
		}
		count, err := j.activeProcessCount()
		if err != nil || ctx.Err() != nil || !time.Now().Before(deadline) {
			return errDrainUnknown
		}
		if count == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return errDrainUnknown
		case <-ticker.C:
		}
	}
}
