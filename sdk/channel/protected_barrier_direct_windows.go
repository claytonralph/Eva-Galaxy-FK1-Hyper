//go:build windows && hvwindowsstorage && !hvwindowsbroker

package channel

import (
	"errors"
	"fmt"
	"path/filepath"
	"syscall"
)

// Windows has no assumed POSIX directory fsync equivalence. Require the
// documented volume-wide flush, which typically needs administrator rights.
// The candidate does not auto-elevate. No write is issued to the raw volume.
func syncPrivateDir(dir string) error {
	p, e := winPath(dir, false)
	if e != nil {
		return e
	}
	v := filepath.VolumeName(p)
	wp, e := u16(`\\.\` + v)
	if e != nil {
		return e
	}
	h, e := syscall.CreateFile(wp, syscall.GENERIC_WRITE, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_EXISTING, 0, 0)
	if e != nil {
		return fmt.Errorf("channel: strict Windows volume flush unavailable: %w", e)
	}
	e = errors.Join(syscall.FlushFileBuffers(h), syscall.CloseHandle(h))
	if e != nil {
		return fmt.Errorf("channel: strict Windows volume flush failed: %w", e)
	}
	return nil
}
