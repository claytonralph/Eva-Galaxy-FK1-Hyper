//go:build windows && hvwindowsstorage

package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"unsafe"
	"vtmlabs.local/evachannel/channel"
)

func TestWindowsScopedCredentialOwner(t *testing.T) {
	root := t.TempDir()
	if err := channel.WindowsCredentialBarrier(root); err != nil {
		t.Skipf("BLOCKED: %v", err)
	}
	dir := filepath.Join(root, "credentials")
	if err := channel.WindowsCreateCredentialDirectory(dir); err != nil {
		t.Fatal(err)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	sentinel := errors.New("writer sentinel")
	path := filepath.Join(dir, "canonical-writer-test")
	if err := withCredentialOwner(func() error {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		if err = f.Close(); err != nil {
			return err
		}
		return sentinel
	}); !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	if err := channel.WindowsCredentialFile(path); err != nil {
		t.Fatal(err)
	}
	var token syscall.Token
	r, _, err := ownerOpenThread.Call(^uintptr(1), syscall.TOKEN_QUERY, 1, uintptr(unsafe.Pointer(&token)))
	if r != 0 {
		token.Close()
		t.Fatal("impersonation leaked after writer failure")
	}
	if !errors.Is(err, syscall.Errno(1008)) {
		t.Fatal(err)
	}
	// An existing impersonation context must not be replaced.
	if r, _, err := ownerImpersonate.Call(2); r == 0 {
		t.Fatal(err)
	}
	defer func() {
		if r, _, err := ownerRevert.Call(); r == 0 {
			t.Fatal(err)
		}
	}()
	called := false
	if err := withCredentialOwner(func() error { called = true; return nil }); err == nil || called {
		t.Fatal("existing token overwritten")
	}
}
