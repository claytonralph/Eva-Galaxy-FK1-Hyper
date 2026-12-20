//go:build windows && hvwindowsstorage

package channel

// Test-only integrated credential support. The parent namespace must be
// trusted, the filesystem local NTFS, and the strict volume barrier available.
// Canonical FK-1 writers remain unmodified. No ordinary-user fallback.
import (
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func WindowsCredentialCandidate() bool { return true }
func WindowsCredentialDirectory(path string) error {
	f, e := openWindowsCredential(path, true)
	if e != nil {
		return e
	}
	return f.Close()
}
func openWindowsCredential(path string, dir bool) (*os.File, error) {
	p, e := winPath(path, false)
	if e != nil {
		return nil, e
	}
	wp, e := u16(p)
	if e != nil {
		return nil, e
	}
	flags := uint32(syscall.FILE_FLAG_OPEN_REPARSE_POINT)
	if dir {
		flags |= syscall.FILE_FLAG_BACKUP_SEMANTICS
	}
	h, e := syscall.CreateFile(wp, syscall.GENERIC_READ|readControl, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, flags, 0)
	if e != nil {
		return nil, e
	}
	if e = validateWindowsACL(h, dir, true); e != nil {
		syscall.CloseHandle(h)
		return nil, e
	}
	return os.NewFile(uintptr(h), p), nil
}
func WindowsCreateCredentialDirectory(path string) error {
	p, e := winPath(path, true)
	if e != nil {
		return e
	}
	if e = syncPrivateDir(filepath.Dir(p)); e != nil {
		return e
	}
	wp, e := u16(p)
	if e != nil {
		return e
	}
	sa, free, e := privateSDFlags("OICI")
	if e != nil {
		return e
	}
	defer free()
	if e = syscall.CreateDirectory(wp, &sa); e != nil {
		return e
	}
	if e = WindowsCredentialDirectory(p); e != nil {
		return e
	}
	return syncPrivateDir(filepath.Dir(p))
}
func WindowsCredentialFile(path string) error {
	if e := WindowsCredentialDirectory(filepath.Dir(path)); e != nil {
		return e
	}
	f, e := openWindowsCredential(path, false)
	if e != nil {
		return e
	}
	return f.Close()
}
func WindowsReadCredentialKey(path string) ([]byte, error) {
	if e := WindowsCredentialDirectory(filepath.Dir(path)); e != nil {
		return nil, e
	}
	f, e := openWindowsCredential(path, false)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 33))
	if e != nil || len(b) != 32 {
		clear(b)
		return nil, errors.New("invalid private key length")
	}
	return b, nil
}
func WindowsGenerateCredentialKey(path string) error {
	parent := filepath.Dir(path)
	if e := WindowsCredentialDirectory(parent); e != nil {
		return e
	}
	if e := syncPrivateDir(parent); e != nil {
		return e
	}
	var k [32]byte
	defer clear(k[:])
	if _, e := rand.Read(k[:]); e != nil {
		return e
	}
	f, e := createPrivateFile(path)
	if e != nil {
		return e
	}
	n, e := f.Write(k[:])
	if n != 32 && e == nil {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return e
	}
	return syncPrivateDir(parent)
}
func WindowsCredentialBarrier(path string) error { return syncPrivateDir(path) }
