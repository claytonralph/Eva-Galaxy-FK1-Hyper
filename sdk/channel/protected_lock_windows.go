//go:build windows && hvwindowsstorage

package channel

// Native qualification candidate only. The ordinary Windows build remains
// fail-closed. The strict barrier flushes the local NTFS volume; it never writes
// raw volume data, and refuses access when the OS cannot grant a flush handle.
// No guarantee against same-account modification or untrusted parent paths.
import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	advapi      = syscall.NewLazyDLL("advapi32.dll")
	kernel      = syscall.NewLazyDLL("kernel32.dll")
	convertSD   = advapi.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	getSecurity = advapi.NewProc("GetSecurityInfo")
	getControl  = advapi.NewProc("GetSecurityDescriptorControl")
	getAce      = advapi.NewProc("GetAce")
	driveType   = kernel.NewProc("GetDriveTypeW")
	volumeInfo  = kernel.NewProc("GetVolumeInformationW")
	volumePath  = kernel.NewProc("GetVolumePathNameW")
	moveFile    = kernel.NewProc("MoveFileExW")
)

const (
	ownerDACL     = 5
	readControl   = 0x20000
	protectedDACL = 0x1000
	presentDACL   = 4
	fileAllAccess = 0x1f01ff
)

func winUserSID() (string, error) {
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
func u16(s string) (*uint16, error) { return syscall.UTF16PtrFromString(s) }

// Reject UNC/device/ADS paths, mount points and reparse ancestors. A trusted
// parent is still required to rule out changes between named operations.
func winPath(path string, missingLeaf bool) (string, error) {
	p, e := filepath.Abs(path)
	if e != nil {
		return "", e
	}
	v := filepath.VolumeName(p)
	if len(v) != 2 || v[1] != ':' || strings.Contains(p[2:], ":") {
		return "", errors.New("channel: local drive path required")
	}
	root := v + `\`
	rp, e := u16(root)
	if e != nil {
		return "", e
	}
	r, _, _ := driveType.Call(uintptr(unsafe.Pointer(rp)))
	if r != 3 {
		return "", errors.New("channel: fixed local drive required")
	}
	var fs [32]uint16
	r, _, err := volumeInfo.Call(uintptr(unsafe.Pointer(rp)), 0, 0, 0, 0, 0, uintptr(unsafe.Pointer(&fs[0])), uintptr(len(fs)))
	if r == 0 {
		return "", err
	}
	if syscall.UTF16ToString(fs[:]) != "NTFS" {
		return "", errors.New("channel: NTFS required")
	}
	cur := root
	parts := strings.Split(strings.TrimPrefix(p, root), `\`)
	for i, part := range parts {
		if part == "" {
			continue
		}
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return "", errors.New("channel: ambiguous Windows path")
		}
		cur = filepath.Join(cur, part)
		wp, e := u16(cur)
		if e != nil {
			return "", e
		}
		attr, e := syscall.GetFileAttributes(wp)
		if e != nil {
			if missingLeaf && i == len(parts)-1 && errors.Is(e, syscall.ERROR_FILE_NOT_FOUND) {
				break
			}
			return "", e
		}
		if attr&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return "", errors.New("channel: reparse path refused")
		}
		if i < len(parts)-1 && attr&syscall.FILE_ATTRIBUTE_DIRECTORY == 0 {
			return "", errors.New("channel: non-directory ancestor")
		}
	}
	// Verify that the actual parent volume is the named drive, not a mounted volume.
	q := p
	if missingLeaf {
		q = filepath.Dir(p)
	}
	qp, e := u16(q)
	if e != nil {
		return "", e
	}
	var actual [1024]uint16
	r, _, err = volumePath.Call(uintptr(unsafe.Pointer(qp)), uintptr(unsafe.Pointer(&actual[0])), uintptr(len(actual)))
	if r == 0 {
		return "", err
	}
	if !strings.EqualFold(syscall.UTF16ToString(actual[:]), root) {
		return "", errors.New("channel: mounted volumes refused")
	}
	return p, nil
}
func privateSD() (syscall.SecurityAttributes, func(), error) { return privateSDFlags("") }
func privateSDFlags(flags string) (syscall.SecurityAttributes, func(), error) {
	sid, e := winUserSID()
	if e != nil {
		return syscall.SecurityAttributes{}, nil, e
	}
	text, e := u16("O:" + sid + "D:P(A;" + flags + ";FA;;;" + sid + ")")
	if e != nil {
		return syscall.SecurityAttributes{}, nil, e
	}
	var sd uintptr
	r, _, err := convertSD.Call(uintptr(unsafe.Pointer(text)), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if r == 0 {
		return syscall.SecurityAttributes{}, nil, err
	}
	sa := syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: sd}
	return sa, func() { syscall.LocalFree(syscall.Handle(sd)) }, nil
}

// GetSecurityInfo checks the opened object, not a guessed POSIX mode. Accept
// only a protected, non-null DACL with a single full-access ACE for its owner,
// which must equal the current process user. No inherited or extra grants.
func validateWindowsHandle(h syscall.Handle, dir bool) error {
	return validateWindowsACL(h, dir, false)
}

// Credential roots have an inheritable owner-only ACE because the unchanged
// canonical identity and audit writers create files using the parent DACL.
func validateWindowsACL(h syscall.Handle, dir, credential bool) error {
	var st syscall.ByHandleFileInformation
	if e := syscall.GetFileInformationByHandle(h, &st); e != nil {
		return e
	}
	if st.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (st.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0) != dir || (!dir && st.NumberOfLinks != 1) {
		return errors.New("channel: unsafe Windows object")
	}
	if !dir {
		t, e := syscall.GetFileType(h)
		if e != nil {
			return e
		}
		if t != 1 {
			return errors.New("channel: non-disk file")
		}
	}
	var owner *syscall.SID
	var dacl, sd unsafe.Pointer
	r, _, _ := getSecurity.Call(uintptr(h), 1, ownerDACL, uintptr(unsafe.Pointer(&owner)), 0, uintptr(unsafe.Pointer(&dacl)), 0, uintptr(unsafe.Pointer(&sd)))
	if r != 0 {
		return syscall.Errno(r)
	}
	if sd == nil {
		return errors.New("channel: missing security descriptor")
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	if owner == nil || dacl == nil {
		return errors.New("channel: missing owner or DACL")
	}
	sid, e := winUserSID()
	if e != nil {
		return e
	}
	osid, e := owner.String()
	if e != nil {
		return e
	}
	if osid != sid {
		return errors.New("channel: foreign owner")
	}
	var control uint16
	var rev uint32
	r, _, err := getControl.Call(uintptr(sd), uintptr(unsafe.Pointer(&control)), uintptr(unsafe.Pointer(&rev)))
	if r == 0 {
		return err
	}
	if control&presentDACL == 0 || ((!credential || dir) && control&protectedDACL == 0) {
		return errors.New("channel: unprotected DACL")
	}
	// ACL header: revision, reserved, size, ACE count, reserved.
	if *(*uint16)(unsafe.Add(dacl, 4)) != 1 {
		return errors.New("channel: unexpected ACL grants")
	}
	var ace unsafe.Pointer
	r, _, err = getAce.Call(uintptr(dacl), 0, uintptr(unsafe.Pointer(&ace)))
	if r == 0 {
		return err
	}
	if ace == nil || *(*uint8)(ace) != 0 || *(*uint16)(unsafe.Add(ace, 2)) < 20 || *(*uint32)(unsafe.Add(ace, 4)) != fileAllAccess {
		return errors.New("channel: unexpected access ACE")
	}
	flags := *(*uint8)(unsafe.Add(ace, 1))
	if !credential && flags != 0 || credential && dir && flags != 3 || credential && !dir && !(flags == 0 && control&protectedDACL != 0 || flags == 16) {
		return errors.New("channel: unexpected access inheritance")
	}
	asid, e := (*syscall.SID)(unsafe.Add(ace, 8)).String()
	if e != nil {
		return e
	}
	if asid != sid {
		return errors.New("channel: unexpected access principal")
	}
	return nil
}
func winOpen(path string, dir, writable, create, exclusive bool) (*os.File, error) {
	p, e := winPath(path, create)
	if e != nil {
		return nil, e
	}
	wp, e := u16(p)
	if e != nil {
		return nil, e
	}
	access := uint32(syscall.GENERIC_READ | readControl)
	if writable {
		access |= syscall.GENERIC_WRITE
	}
	share := uint32(syscall.FILE_SHARE_READ)
	if exclusive {
		share = 0
	}
	flags := uint32(syscall.FILE_FLAG_OPEN_REPARSE_POINT)
	if dir {
		flags |= syscall.FILE_FLAG_BACKUP_SEMANTICS
	}
	disp := uint32(syscall.OPEN_EXISTING)
	var sa *syscall.SecurityAttributes
	if create {
		s, free, e := privateSD()
		if e != nil {
			return nil, e
		}
		defer free()
		sa = &s
		disp = syscall.CREATE_NEW
	}
	h, e := syscall.CreateFile(wp, access, share, sa, disp, flags, 0)
	if e != nil {
		return nil, e
	}
	if e = validateWindowsHandle(h, dir); e != nil {
		syscall.CloseHandle(h)
		return nil, e
	}
	return os.NewFile(uintptr(h), p), nil
}
func checkPrivate(path string, dir bool) error {
	f, e := winOpen(path, dir, false, false, false)
	if e != nil {
		return e
	}
	return f.Close()
}
func createPrivateDir(path string) error {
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
	sa, free, e := privateSD()
	if e != nil {
		return e
	}
	defer free()
	if e = syscall.CreateDirectory(wp, &sa); e != nil {
		return e
	}
	if e = checkPrivate(p, true); e != nil {
		return e
	}
	return syncPrivateDir(filepath.Dir(p))
}
func lockProtected(dir string) (*os.File, error) {
	if e := syncPrivateDir(dir); e != nil {
		return nil, e
	}
	p := filepath.Join(dir, ".lock")
	f, e := winOpen(p, false, true, true, true)
	if errors.Is(e, os.ErrExist) {
		return winOpen(p, false, true, false, true)
	}
	return f, e
}
func openPrivateExisting(path string, writable bool) (*os.File, error) {
	return winOpen(path, false, writable, false, false)
}
func createPrivateFile(path string) (*os.File, error) { return winOpen(path, false, true, true, false) }
func createPrivateTemp(dir string) (*os.File, error) {
	for i := 0; i < 8; i++ {
		var r [16]byte
		if _, e := rand.Read(r[:]); e != nil {
			return nil, e
		}
		f, e := createPrivateFile(filepath.Join(dir, ".pending-"+hex.EncodeToString(r[:])))
		if !errors.Is(e, os.ErrExist) {
			return f, e
		}
	}
	return nil, errors.New("channel: temporary filename collisions")
}
func replacePrivate(src, dst string) error {
	if !strings.EqualFold(filepath.Dir(src), filepath.Dir(dst)) {
		return errors.New("channel: same-directory replacement required")
	}
	if e := checkPrivate(src, false); e != nil {
		return e
	}
	if e := checkPrivate(dst, false); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	a, e := u16(src)
	if e != nil {
		return e
	}
	b, e := u16(dst)
	if e != nil {
		return e
	}
	r, _, err := moveFile.Call(uintptr(unsafe.Pointer(a)), uintptr(unsafe.Pointer(b)), 0x1|0x8)
	if r == 0 {
		return err
	}
	return nil
}
