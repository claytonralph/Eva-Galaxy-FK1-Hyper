//go:build windows

package winbarrier

import (
	"crypto/rand"
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

var k = syscall.NewLazyDLL("kernel32.dll")
var a = syscall.NewLazyDLL("advapi32.dll")
var volumeName = k.NewProc("GetVolumeNameForVolumeMountPointW")
var driveType = k.NewProc("GetDriveTypeW")
var volumeInfo = k.NewProc("GetVolumeInformationW")
var getSecurity = a.NewProc("GetSecurityInfo")
var convertSD = a.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
var createPipe = k.NewProc("CreateNamedPipeW")
var connectPipe = k.NewProc("ConnectNamedPipe")
var disconnectPipe = k.NewProc("DisconnectNamedPipe")
var setPipe = k.NewProc("SetNamedPipeHandleState")
var peekPipe = k.NewProc("PeekNamedPipe")

const clientRights = 0x12018b // READ/WRITE_DATA, READ_EA, READ/WRITE_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE; no CREATE_PIPE_INSTANCE.
const noData = syscall.Errno(232)
const pipeListening = syscall.Errno(536)
const pipeConnected = syscall.Errno(535)
const pipeBusy = syscall.Errno(231)
const brokenPipe = syscall.Errno(109)
const pipeNotConnected = syscall.Errno(233)

func VolumeForRoot(root string) (string, error) {
	p, e := syscall.UTF16PtrFromString(root)
	if e != nil {
		return "", e
	}
	var buf [64]uint16
	r, _, e := volumeName.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if r == 0 {
		return "", e
	}
	v := syscall.UTF16ToString(buf[:])
	_, e = PipeName(v)
	return v, e
}
func checkVolume(volume string) error {
	if _, e := PipeName(volume); e != nil {
		return e
	}
	p, e := syscall.UTF16PtrFromString(volume)
	if e != nil {
		return e
	}
	r, _, _ := driveType.Call(uintptr(unsafe.Pointer(p)))
	if r != 3 {
		return errors.New("fixed local volume required")
	}
	var fs [32]uint16
	r, _, e = volumeInfo.Call(uintptr(unsafe.Pointer(p)), 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&fs[0])), uintptr(len(fs)))
	if r == 0 {
		return e
	}
	if syscall.UTF16ToString(fs[:]) != "NTFS" {
		return errors.New("NTFS required")
	}
	return nil
}
func openVolume(volume string) (syscall.Handle, error) {
	if e := checkVolume(volume); e != nil {
		return 0, e
	}
	p, e := syscall.UTF16PtrFromString(volume[:len(volume)-1])
	if e != nil {
		return 0, e
	}
	return syscall.CreateFile(p, syscall.GENERIC_WRITE, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE, nil, syscall.OPEN_EXISTING, 0, 0)
}
func ownerIsSystem(h syscall.Handle) error {
	var owner *syscall.SID
	var sd uintptr
	r, _, _ := getSecurity.Call(uintptr(h), 1, 1, uintptr(unsafe.Pointer(&owner)), 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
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
	sid, e := owner.String()
	if e != nil {
		return e
	}
	if sid != "S-1-5-18" {
		return errors.New("flush pipe is not owned by LocalSystem")
	}
	return nil
}
func currentSID() (string, error) {
	t, e := syscall.OpenCurrentProcessToken()
	if e != nil {
		return "", e
	}
	defer t.Close()
	u, e := t.GetTokenUser()
	if e != nil {
		return "", e
	}
	return u.User.Sid.String()
}
func readMessage(h syscall.Handle, buf []byte, deadline time.Time, stop func() bool) error {
	for time.Now().Before(deadline) && !stop() {
		var n uint32
		e := syscall.ReadFile(h, buf, &n, nil)
		if e == nil {
			if int(n) != len(buf) {
				return errors.New("short pipe message")
			}
			return nil
		}
		if !errors.Is(e, noData) {
			return e
		}
		time.Sleep(5 * time.Millisecond)
	}
	return errors.New("pipe read deadline or stop")
}
func writeMessage(h syscall.Handle, buf []byte) error {
	var n uint32
	e := syscall.WriteFile(h, buf, &n, nil)
	if e != nil {
		return e
	}
	if int(n) != len(buf) {
		return errors.New("short pipe write")
	}
	return nil
}

// Flush never uses an unprivileged fallback and never sends a path or handle.
func Flush(root string) error {
	volume, e := VolumeForRoot(root)
	if e != nil {
		return e
	}
	name, e := PipeName(volume)
	if e != nil {
		return e
	}
	p, e := syscall.UTF16PtrFromString(name)
	if e != nil {
		return e
	}
	deadline := time.Now().Add(60 * time.Second)
	var h syscall.Handle
	for {
		h, e = syscall.CreateFile(p, clientRights, 0, nil, syscall.OPEN_EXISTING, 0x100000|0x10000, 0)
		if e == nil {
			break
		}
		if !errors.Is(e, pipeBusy) || time.Now().After(deadline) {
			return fmt.Errorf("durability service unavailable: %w", e)
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer syscall.CloseHandle(h)
	if e = ownerIsSystem(h); e != nil {
		return e
	}
	mode := uint32(3)
	r, _, e := setPipe.Call(uintptr(h), uintptr(unsafe.Pointer(&mode)), 0, 0)
	if r == 0 {
		return e
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	req := MakeRequest(nonce)
	if e = writeMessage(h, req[:]); e != nil {
		return e
	}
	var reply [ReplySize]byte
	if e = readMessage(h, reply[:], deadline, func() bool { return false }); e != nil {
		return e
	}
	return CheckReply(req, reply[:])
}

// Serve accepts only fixed-volume flush requests. The caller is expected to
// be SCM-managed LocalSystem. No raw-volume writes, caller paths or commands.
// One pipe instance, one request at a time, no impersonation of client.
func Serve(volume string, accounts []string, stop func() bool, ready func() error) error {
	sid, e := currentSID()
	if e != nil || sid != "S-1-5-18" {
		return errors.New("LocalSystem service identity required")
	}
	descriptor, e := ServiceSDDL(accounts)
	if e != nil {
		return e
	}
	name, e := PipeName(volume)
	if e != nil {
		return e
	}
	vol, e := openVolume(volume)
	if e != nil {
		return e
	}
	defer syscall.CloseHandle(vol)
	// A pre-existing handle to the approved volume is retained; it is never sent to a client.
	p, e := syscall.UTF16PtrFromString(name)
	if e != nil {
		return e
	}
	sddl, e := syscall.UTF16PtrFromString(descriptor)
	if e != nil {
		return e
	}
	var sd uintptr
	r, _, e := convertSD.Call(uintptr(unsafe.Pointer(sddl)), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if r == 0 {
		return e
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	sa := syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: sd}
	// DUPLEX | FIRST_PIPE_INSTANCE; message type/read, nonblocking, reject remote.
	raw, _, e := createPipe.Call(uintptr(unsafe.Pointer(p)), 3|0x80000, 4|2|1|8, 1, 256, 256, 0, uintptr(unsafe.Pointer(&sa)))
	if raw == ^uintptr(0) {
		return e
	}
	h := syscall.Handle(raw)
	defer syscall.CloseHandle(h)
	if e = ownerIsSystem(h); e != nil {
		return e
	}
	if e = ready(); e != nil {
		return e
	}
	for !stop() {
		r, _, e := connectPipe.Call(uintptr(h), 0)
		// In PIPE_NOWAIT, nonzero on the first call after disconnect only
		// means listening. Re-query until an actual connected client is reported.
		if r != 0 {
			continue
		}
		if !errors.Is(e, pipeConnected) {
			if errors.Is(e, pipeListening) {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			if errors.Is(e, noData) || errors.Is(e, pipeNotConnected) {
				disconnectPipe.Call(uintptr(h))
				continue
			}
			return e
		}
		var req [RequestSize]byte
		if e = readMessage(h, req[:], time.Now().Add(2*time.Second), stop); e == nil {
			reply, flushErr := MakeReply(req[:], func() error { return syscall.FlushFileBuffers(vol) })
			if reply[0] == version {
				if e = writeMessage(h, reply[:]); e == nil { // Wait for client to read and close, not a blocking pipe flush.
					deadline := time.Now().Add(2 * time.Second)
					for time.Now().Before(deadline) && !stop() {
						var avail uint32
						r, _, err := peekPipe.Call(uintptr(h), 0, 0, 0, uintptr(unsafe.Pointer(&avail)), 0)
						if r == 0 && (errors.Is(err, brokenPipe) || errors.Is(err, pipeNotConnected) || errors.Is(err, noData)) {
							break
						}
						if r == 0 || avail != 0 {
							break
						}
						time.Sleep(5 * time.Millisecond)
					}
				}
				_ = flushErr
			}
		}
		disconnectPipe.Call(uintptr(h))
		time.Sleep(5 * time.Millisecond)
	}
	return nil
}
