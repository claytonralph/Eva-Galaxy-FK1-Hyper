//go:build linux || darwin

package channel

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func lockProtected(dir string) (*os.File, error) {
	p := filepath.Join(dir, ".lock")
	fd, err := syscall.Open(p, syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), p)
	if err = checkOpenedPrivate(f, p, nil); err != nil {
		f.Close()
		return nil, err
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	if err = checkOpenedPrivate(f, p, nil); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Private existing files only. Reject symlink swaps and avoid blocking on a
// substituted FIFO before checking the opened descriptor. A trusted parent
// directory is still a precondition, not a sandbox guarantee.
func openPrivateExisting(path string, writable bool) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !privateRegular(before) {
		return nil, errors.New("channel: unsafe private file")
	}
	flags := syscall.O_RDONLY
	if writable {
		flags = syscall.O_RDWR
	}
	fd, err := syscall.Open(path, flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if err = checkOpenedPrivate(f, path, before); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
func privateRegular(st os.FileInfo) bool { return st.Mode().IsRegular() && st.Mode().Perm()&0077 == 0 }
func checkOpenedPrivate(f *os.File, path string, before os.FileInfo) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	named, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !privateRegular(st) || !privateRegular(named) || !os.SameFile(st, named) || (before != nil && !os.SameFile(st, before)) {
		return errors.New("channel: unsafe or replaced private file")
	}
	return nil
}

func checkPrivate(path string, dir bool) error {
	f, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if f.IsDir() != dir || (!dir && !f.Mode().IsRegular()) || f.Mode().Perm()&0077 != 0 {
		return errors.New("channel: unsafe store path or permissions")
	}
	return nil
}

func createPrivateDir(dir string) error              { return os.Mkdir(dir, 0700) }
func createPrivateTemp(dir string) (*os.File, error) { return os.CreateTemp(dir, ".pending-") }
func createPrivateFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
}
func replacePrivate(src, dst string) error { return os.Rename(src, dst) }
func syncPrivateDir(dir string) error {
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	return errors.Join(d.Sync(), d.Close())
}
