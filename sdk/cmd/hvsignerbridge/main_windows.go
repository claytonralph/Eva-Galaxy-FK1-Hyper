//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

var kernel = syscall.NewLazyDLL("kernel32.dll")
var adv = syscall.NewLazyDLL("advapi32.dll")
var create = kernel.NewProc("CreateNamedPipeW")
var connect = kernel.NewProc("ConnectNamedPipe")
var disconnect = kernel.NewProc("DisconnectNamedPipe")
var state = kernel.NewProc("SetNamedPipeHandleState")
var security = adv.NewProc("GetSecurityInfo")
var convert = adv.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
var membership = adv.NewProc("CheckTokenMembership")
var createJob = kernel.NewProc("CreateJobObjectW")
var setJob = kernel.NewProc("SetInformationJobObject")
var assignJob = kernel.NewProc("AssignProcessToJobObject")

// A non-inheritable job handle is held solely by the daemon. Its closure
// retires the daemon and all signer children. No breakaway is allowed.
type basicLimit struct {
	PerProcess, PerJob             int64
	Flags                          uint32
	MinWorkingSet, MaxWorkingSet   uintptr
	ActiveProcessLimit             uint32
	Affinity                       uintptr
	PriorityClass, SchedulingClass uint32
}
type extendedLimit struct {
	Basic                                          basicLimit
	IO                                             [6]uint64
	ProcessMemory, JobMemory, PeakProcess, PeakJob uintptr
}

func bindDaemonJob() (syscall.Handle, error) {
	raw, _, e := createJob.Call(0, 0)
	if raw == 0 {
		return 0, e
	}
	h := syscall.Handle(raw)
	info := extendedLimit{Basic: basicLimit{Flags: 0x2000 | 0x8, ActiveProcessLimit: slots + 1}}
	r, _, e := setJob.Call(raw, 9, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	if r == 0 {
		syscall.CloseHandle(h)
		return 0, e
	}
	r, _, e = assignJob.Call(raw, ^uintptr(0))
	if r == 0 {
		syscall.CloseHandle(h)
		return 0, e
	}
	return h, nil
}

const noData = syscall.Errno(232)
const listening = syscall.Errno(536)
const connected = syscall.Errno(535)
const busy = syscall.Errno(231)
const broken = syscall.Errno(109)
const notConnected = syscall.Errno(233)
const clientRights = 0x12018b

func ordinary(expected string) error {
	t, e := syscall.OpenCurrentProcessToken()
	if e != nil {
		return e
	}
	defer t.Close()
	u, e := t.GetTokenUser()
	if e != nil {
		return e
	}
	sid, e := u.User.Sid.String()
	if e != nil || sid != expected {
		return errors.New("wrong OS principal")
	}
	var typ uint32
	var n uint32
	if e = syscall.GetTokenInformation(t, 18, (*byte)(unsafe.Pointer(&typ)), 4, &n); e != nil || n != 4 || typ != 1 {
		return errors.New("ordinary account token required")
	}
	group, e := syscall.StringToSid("S-1-5-32-544")
	if e != nil {
		return e
	}
	var isMember int32
	r, _, e := membership.Call(0, uintptr(unsafe.Pointer(group)), uintptr(unsafe.Pointer(&isMember)))
	if r == 0 {
		return e
	}
	if isMember != 0 {
		return errors.New("administrator refused")
	}
	return nil
}
func pipeOwner(h syscall.Handle, expected string) error {
	var owner *syscall.SID
	var sd uintptr
	r, _, _ := security.Call(uintptr(h), 1, 1, uintptr(unsafe.Pointer(&owner)), 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 {
		return syscall.Errno(r)
	}
	if sd == 0 {
		return errors.New("missing security descriptor")
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	if owner == nil {
		return errors.New("missing pipe owner")
	}
	s, e := owner.String()
	if e != nil || s != expected {
		return errors.New("signer pipe owner mismatch")
	}
	return nil
}

// Require local, canonical paths. Deployment also requires an administrator
// to inspect ancestor ACLs, reparse points and executable/config ownership.
func localPath(p string) bool {
	v := filepath.VolumeName(p)
	return len(v) == 2 && v[1] == ':' && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p[2:], ":\x00\r\n")
}
func loadConfig() (config, error) {
	var c config
	p, e := os.Executable()
	if e != nil {
		return c, e
	}
	f, e := os.Open(filepath.Join(filepath.Dir(p), "hvsignerbridge.json"))
	if e != nil {
		return c, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 8193))
	if e != nil || len(b) > 8192 {
		return c, errors.New("invalid config size")
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		return c, e
	}
	var extra any
	if e = d.Decode(&extra); e != io.EOF {
		return c, errors.New("trailing config data")
	}
	if e = c.validatePrincipals(); e != nil {
		return c, e
	}
	for _, p := range []string{c.Binary, c.Key, c.Unlock, c.Audit} {
		if !localPath(p) {
			return c, errors.New("canonical absolute local paths required")
		}
	}
	if strings.EqualFold(c.Binary, p) {
		return c, errors.New("recursive bridge binary refused")
	}
	return c, nil
}

type pipeIO struct {
	h   syscall.Handle
	ctx context.Context
}

func pause(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(5 * time.Millisecond):
		return nil
	}
}
func (p pipeIO) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		if e := p.ctx.Err(); e != nil {
			return 0, e
		}
		var n uint32
		e := syscall.ReadFile(p.h, b, &n, nil)
		if n > 0 {
			return int(n), e
		}
		if errors.Is(e, broken) || errors.Is(e, notConnected) {
			return 0, io.EOF
		}
		if e != nil && !errors.Is(e, noData) {
			return 0, e
		}
		if e = pause(p.ctx); e != nil {
			return 0, e
		}
	}
}
func (p pipeIO) Write(b []byte) (int, error) {
	done := 0
	deadline := time.Now().Add(5 * time.Second)
	for done < len(b) {
		if e := p.ctx.Err(); e != nil {
			return done, e
		}
		if time.Now().After(deadline) {
			return done, errors.New("signer transport write stalled")
		}
		var n uint32
		e := syscall.WriteFile(p.h, b[done:], &n, nil)
		done += int(n)
		if e != nil && !errors.Is(e, noData) {
			return done, e
		}
		if n != 0 {
			deadline = time.Now().Add(5 * time.Second)
		} else if e = pause(p.ctx); e != nil {
			return done, e
		}
	}
	return done, nil
}
func makePipe(c config, i int) (syscall.Handle, error) {
	name, _ := syscall.UTF16PtrFromString(c.pipe(i))
	desc, e := c.sddl()
	if e != nil {
		return 0, e
	}
	s, _ := syscall.UTF16PtrFromString(desc)
	var sd uintptr
	r, _, e := convert.Call(uintptr(unsafe.Pointer(s)), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if r == 0 {
		return 0, e
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	sa := syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: sd}
	h, _, e := create.Call(uintptr(unsafe.Pointer(name)), 3|0x80000, 1|8, 1, 65536, 65536, 0, uintptr(unsafe.Pointer(&sa)))
	if h == ^uintptr(0) {
		return 0, e
	}
	handle := syscall.Handle(h)
	if e = pipeOwner(handle, c.SignerSID); e != nil {
		syscall.CloseHandle(handle)
		return 0, e
	}
	return handle, nil
}
func clientPipe(c config) (syscall.Handle, error) {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for i := 0; i < slots; i++ {
			p, _ := syscall.UTF16PtrFromString(c.pipe(i))
			h, e := syscall.CreateFile(p, clientRights, 0, nil, syscall.OPEN_EXISTING, 0x100000|0x10000, 0)
			if e != nil {
				if errors.Is(e, busy) || errors.Is(e, syscall.ERROR_FILE_NOT_FOUND) {
					continue
				}
				return 0, e
			}
			if e = pipeOwner(h, c.SignerSID); e != nil {
				syscall.CloseHandle(h)
				return 0, e
			}
			mode := uint32(1)
			r, _, e := state.Call(uintptr(h), uintptr(unsafe.Pointer(&mode)), 0, 0)
			if r == 0 {
				syscall.CloseHandle(h)
				return 0, e
			}
			return h, nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return 0, errors.New("signer bridge unavailable or busy")
}
func client(c config, args []string) error {
	if e := ordinary(c.AppSID); e != nil {
		return e
	}
	mode, e := c.mode(args)
	if e != nil {
		return e
	}
	h, e := clientPipe(c)
	if e != nil {
		return e
	}
	defer syscall.CloseHandle(h)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Hour)
	defer cancel()
	p := pipeIO{h, ctx}
	if _, e = p.Write([]byte{mode}); e != nil {
		return e
	}
	go func() {
		if e := sendStream(p, os.Stdin); e != nil {
			cancel()
			return
		}
		if e := frame(p, frameEOF, nil); e != nil {
			cancel()
		}
	}()
	for {
		k, b, e := readFrame(p)
		if e != nil {
			return e
		}
		switch k {
		case frameData:
			if n, e := os.Stdout.Write(b); e != nil || n != len(b) {
				return errors.New("signer output failed")
			}
		case frameStatus:
			if b[0] == 0 {
				return nil
			}
			return errors.New("signer operation failed")
		default:
			return errors.New("unexpected server frame")
		}
	}
}
func serveSession(c config, h syscall.Handle) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Hour)
	defer cancel()
	pre, done := context.WithTimeout(ctx, 3*time.Second)
	var mode [1]byte
	_, e := io.ReadFull(pipeIO{h, pre}, mode[:])
	done()
	if e != nil {
		return e
	}
	args, e := c.args(mode[0])
	if e != nil {
		return e
	}
	// Child inherits the signer's own ordinary token; no password, impersonation,
	// shell, or client-selected executable/argument/path is used.
	cmd := exec.CommandContext(ctx, c.Binary, args...)
	cmd.Dir = filepath.Dir(c.Binary)
	childIn, parentIn, e := os.Pipe()
	if e != nil {
		return e
	}
	defer parentIn.Close()
	childOut, parentOut, e := os.Pipe()
	if e != nil {
		childIn.Close()
		return e
	}
	defer childOut.Close()
	cmd.Stdin = childIn
	cmd.Stdout = parentOut
	e = cmd.Start()
	childIn.Close()
	parentOut.Close()
	if e != nil {
		return e
	}
	p := pipeIO{h, ctx}
	var inputEOF atomic.Bool
	readerDone := make(chan struct{})
	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()
	// Continue monitoring the pipe after an input EOF to retire a child if
	// the application disappears before receiving the final status.
	go func() {
		defer close(readerDone)
		defer parentIn.Close()
		for {
			k, b, e := readFrame(p)
			if e != nil {
				cancel()
				return
			}
			if k == frameEOF {
				inputEOF.Store(true)
				parentIn.Close()
				timer := time.AfterFunc(5*time.Second, cancel)
				defer timer.Stop()
				var extra [1]byte
				_, _ = p.Read(extra[:])
				cancel()
				return
			}
			if k != frameData {
				cancel()
				return
			}
			if n, e := parentIn.Write(b); e != nil || n != len(b) {
				cancel()
				return
			}
		}
	}()
	outputErr := sendStream(p, childOut)
	if outputErr != nil {
		cancel()
	}
	var childErr error
	select {
	case childErr = <-waitDone:
	case <-ctx.Done():
		childErr = <-waitDone
	case <-time.After(5 * time.Second):
		cancel()
		childErr = <-waitDone
	}
	if outputErr == nil && ctx.Err() == nil {
		status := byte(0)
		if childErr != nil || !inputEOF.Load() {
			status = 1
		}
		outputErr = frame(p, frameStatus, []byte{status})
		if outputErr == nil {
			select {
			case <-readerDone:
			case <-time.After(2 * time.Second):
			}
		}
	}
	cancel()
	parentIn.Close()
	<-readerDone
	return errors.Join(outputErr, childErr)
}
func serve(c config) error {
	if e := ordinary(c.SignerSID); e != nil {
		return e
	}
	_, e := bindDaemonJob()
	if e != nil {
		return fmt.Errorf("signer job isolation: %w", e)
	}
	// Keep the non-inheritable job handle open until process exit.
	handles := make([]syscall.Handle, 0, slots)
	for i := 0; i < slots; i++ {
		h, e := makePipe(c, i)
		if e != nil {
			for _, h := range handles {
				syscall.CloseHandle(h)
			}
			return e
		}
		handles = append(handles, h)
	}
	fmt.Fprintln(os.Stderr, "PRIVATE signer bridge ready; 4 session slots")
	errs := make(chan error, slots)
	for _, h := range handles {
		go func(h syscall.Handle) {
			defer syscall.CloseHandle(h)
			for {
				r, _, e := connect.Call(uintptr(h), 0)
				if r != 0 {
					continue
				}
				if errors.Is(e, listening) {
					time.Sleep(5 * time.Millisecond)
					continue
				}
				if errors.Is(e, noData) || errors.Is(e, notConnected) {
					disconnect.Call(uintptr(h))
					continue
				}
				if !errors.Is(e, connected) {
					errs <- e
					return
				}
				_ = serveSession(c, h)
				disconnect.Call(uintptr(h))
				time.Sleep(5 * time.Millisecond)
			}
		}(h)
	}
	return <-errs
}
func main() {
	c, e := loadConfig()
	if e == nil {
		if len(os.Args) == 2 && os.Args[1] == "--serve" {
			e = serve(c)
		} else {
			e = client(c, os.Args[1:])
		}
	}
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
