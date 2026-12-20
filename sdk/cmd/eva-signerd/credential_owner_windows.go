//go:build windows && hvwindowsstorage

package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	ownerAdvapi      = syscall.NewLazyDLL("advapi32.dll")
	ownerImpersonate = ownerAdvapi.NewProc("ImpersonateSelf")
	ownerOpenThread  = ownerAdvapi.NewProc("OpenThreadToken")
	ownerSet         = ownerAdvapi.NewProc("SetTokenInformation")
	ownerRevert      = ownerAdvapi.NewProc("RevertToSelf")
)

// withCredentialOwner scopes the canonical writer's default owner to the
// current user SID, not an elevated token's default Administrators group.
// The token belongs to this locked OS thread only. No privilege elevation,
// DACL alteration, or relaxation of existing file checks is performed.
// The supplied writer must execute synchronous file creation on this thread.
func withCredentialOwner(write func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Never overwrite an existing impersonation context.
	const noToken = syscall.Errno(1008)
	const securityImpersonation = 2
	currentThread := ^uintptr(1) // GetCurrentThread pseudo-handle
	var token syscall.Token
	r, _, e := ownerOpenThread.Call(currentThread, syscall.TOKEN_QUERY, 1, uintptr(unsafe.Pointer(&token)))
	if r != 0 {
		token.Close()
		return errors.New("unexpected pre-existing signer impersonation token")
	}
	if !errors.Is(e, noToken) {
		return fmt.Errorf("inspect signer thread token: %w", e)
	}
	r, _, e = ownerImpersonate.Call(securityImpersonation)
	if r == 0 {
		return fmt.Errorf("create scoped signer token: %w", e)
	}
	defer func() {
		if r, _, e := ownerRevert.Call(); r == 0 {
			// Never return an impersonating OS thread to the Go scheduler.
			fmt.Fprintln(os.Stderr, "cannot revert signer token:", e)
			os.Exit(1)
		}
	}()
	r, _, e = ownerOpenThread.Call(currentThread, syscall.TOKEN_QUERY|syscall.TOKEN_ADJUST_DEFAULT, 1, uintptr(unsafe.Pointer(&token)))
	if r == 0 {
		return fmt.Errorf("open scoped signer token: %w", e)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	expected, err := user.User.Sid.String()
	if err != nil {
		return err
	}
	owner := struct{ SID *syscall.SID }{user.User.Sid}
	r, _, e = ownerSet.Call(uintptr(token), syscall.TokenOwner, uintptr(unsafe.Pointer(&owner)), unsafe.Sizeof(owner))
	runtime.KeepAlive(user)
	if r == 0 {
		return fmt.Errorf("set scoped signer default owner: %w", e)
	}
	// Read back the token owner. The buffer is ample for a TOKEN_OWNER and
	// the maximum Windows SID; reject any unexpected response.
	var buf [256]byte
	var n uint32
	if err = syscall.GetTokenInformation(token, syscall.TokenOwner, &buf[0], uint32(len(buf)), &n); err != nil {
		return err
	}
	if n < uint32(unsafe.Sizeof(owner)) {
		return errors.New("short token owner")
	}
	sid := *(**syscall.SID)(unsafe.Pointer(&buf[0]))
	if sid == nil {
		return errors.New("missing token owner SID")
	}
	actual, err := sid.String()
	runtime.KeepAlive(buf)
	if err != nil {
		return err
	}
	if actual != expected {
		return errors.New("scoped signer default owner mismatch")
	}
	return write()
}
