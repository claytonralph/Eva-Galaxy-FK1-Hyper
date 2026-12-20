//go:build linux || darwin

package privatekey

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// Read requires a private regular 32-byte file. Avoid following links and
// opening a substituted FIFO in a trusted parent directory. Not a sandbox.
func Read(path string) ([]byte, error) {
	before, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !valid(before) {
		return nil, errors.New("private key must be a private regular 32-byte file")
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	after, e := f.Stat()
	if e != nil {
		return nil, e
	}
	named, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !valid(after) || !valid(named) || !os.SameFile(before, after) || !os.SameFile(named, after) {
		return nil, errors.New("private key changed or is unsafe")
	}
	b, e := io.ReadAll(io.LimitReader(f, 33))
	if e != nil || len(b) != 32 {
		clear(b)
		return nil, errors.New("invalid private key length")
	}
	return b, nil
}
func valid(st os.FileInfo) bool {
	return st.Mode().IsRegular() && st.Mode().Perm()&0077 == 0 && st.Size() == 32
}
