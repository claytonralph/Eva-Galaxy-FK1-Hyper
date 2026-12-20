//go:build windows

// SPDX-License-Identifier: Apache-2.0
// Private test-only service. Admin supplies an immutable volume GUID and account SID.
package main

import (
	"fmt"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"unsafe"
	"vtmlabs.local/evachannel/internal/winbarrier"
)

var adv = syscall.NewLazyDLL("advapi32.dll")
var dispatcher = adv.NewProc("StartServiceCtrlDispatcherW")
var register = adv.NewProc("RegisterServiceCtrlHandlerExW")
var setStatus = adv.NewProc("SetServiceStatus")
var stopping atomic.Bool
var serviceName *uint16
var volume string
var accounts []string
var serviceFailed atomic.Bool

type status struct{ kind, state, accept, winExit, serviceExit, checkpoint, waitHint uint32 }
type entry struct {
	name *uint16
	main uintptr
}

func report(h uintptr, state, accept, exit uint32) error {
	s := status{kind: 16, state: state, accept: accept, winExit: exit}
	if state == 2 || state == 3 {
		s.checkpoint = 1
		s.waitHint = 30000
	}
	r, _, e := setStatus.Call(h, uintptr(unsafe.Pointer(&s)))
	if r == 0 {
		return e
	}
	return nil
}
func control(code, event uint32, data, ctx uintptr) uintptr {
	if code == 1 || code == 5 {
		stopping.Store(true)
		return 0
	}
	if code == 4 {
		return 0
	}
	return 120
}
func serviceMain(argc uint32, argv uintptr) uintptr {
	h, _, _ := register.Call(uintptr(unsafe.Pointer(serviceName)), syscall.NewCallback(control), 0)
	if h == 0 {
		serviceFailed.Store(true)
		return 0
	}
	if e := report(h, 2, 0, 0); e != nil {
		serviceFailed.Store(true)
		_ = report(h, 1, 0, 1)
		return 0
	}
	e := winbarrier.Serve(volume, accounts, stopping.Load, func() error { return report(h, 4, 1|4, 0) })
	if e != nil {
		serviceFailed.Store(true)
		_ = report(h, 1, 0, 1)
	} else {
		_ = report(h, 1, 0, 0)
	}
	return 0
}
func main() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if len(os.Args) != 4 && len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "SCM only: hvflushservice SERVICE_NAME VOLUME_GUID APP_SID [SIGNER_SID]")
		os.Exit(2)
	}
	var e error
	serviceName, e = syscall.UTF16PtrFromString(os.Args[1])
	if e != nil {
		os.Exit(2)
	}
	volume, accounts = os.Args[2], os.Args[3:]
	_, aclErr := winbarrier.ServiceSDDL(accounts)
	if _, e = winbarrier.PipeName(volume); e != nil || aclErr != nil {
		fmt.Fprintln(os.Stderr, "invalid immutable service configuration")
		os.Exit(2)
	}
	table := [2]entry{{serviceName, syscall.NewCallback(serviceMain)}, {}}
	r, _, e := dispatcher.Call(uintptr(unsafe.Pointer(&table[0])))
	runtime.KeepAlive(table)
	if r == 0 {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	if serviceFailed.Load() {
		os.Exit(1)
	}
}
