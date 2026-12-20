//go:build windows && hvwindowsstorage

package channel

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

var winStages = []string{"create", "write", "file-sync", "after-file-sync", "rename", "after-rename", "directory-sync", "after-directory-sync"}
var winKey = bytes.Repeat([]byte{71}, 32) // disposable synthetic test fixture
func winFixture(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if e := syncPrivateDir(d); e != nil {
		t.Skipf("BLOCKED: strict Windows volume flush: %v", e)
	}
	return filepath.Join(d, "store")
}
func winMeta() Meta { return Meta{Version: 1, ID: ChannelID{1}, Inc: Incarnation{2}, Initiator: true} }
func TestWindowsProtectedSnapshot(t *testing.T) {
	d := winFixture(t)
	s, e := CreateProtectedStore(d, winKey)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	m := winMeta()
	if e = s.SaveMeta(m); e != nil {
		t.Fatal(e)
	}
	if e = s.Append(StoredMsg{1, []byte("synthetic-secret-marker")}); e != nil {
		t.Fatal(e)
	}
	if other, e := OpenProtectedStore(d, winKey); e == nil {
		other.Close()
		t.Fatal("second writer accepted")
	}
	// Child must see a genuine Windows sharing violation rather than merely fail
	// authentication. A valid encrypted snapshot has already been committed.
	cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsStorageChild$")
	cmd.Env = append(os.Environ(), "HV_WIN_CHILD=lock", "HV_WIN_DIR="+d)
	if b, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("cross-process lock test: %v %s", e, b)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(d, "state.ehv")
	raw, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(raw, []byte("synthetic-secret-marker")) {
		t.Fatal("plaintext leaked")
	}
	if x, e := OpenProtectedStore(d, make([]byte, 32)); e == nil {
		x.Close()
		t.Fatal("wrong key accepted")
	}
	s, e = OpenProtectedStore(d, winKey)
	if e != nil {
		t.Fatal(e)
	}
	got, q, e := s.Load()
	if e != nil || got == nil || *got != m || len(q) != 1 || string(q[0].Data) != "synthetic-secret-marker" {
		t.Fatal(got, q, e)
	}
	s.Close()
	raw[len(raw)-1] ^= 1
	if e = os.WriteFile(p, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if x, e := OpenProtectedStore(d, winKey); e == nil {
		x.Close()
		t.Fatal("tamper accepted")
	}
}
func TestWindowsProtectedACL(t *testing.T) {
	d := winFixture(t)
	if e := createPrivateDir(d); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(d, "good")
	f, e := createPrivateFile(p)
	if e != nil {
		t.Fatal(e)
	}
	f.Close()
	if e = checkPrivate(p, false); e != nil {
		t.Fatal(e)
	}
	alias := filepath.Join(d, "alias")
	if e = os.Link(p, alias); e != nil {
		t.Fatal(e)
	}
	if x, e := openPrivateExisting(p, false); e == nil {
		x.Close()
		t.Fatal("hard-linked file accepted")
	}
	if e = os.Remove(alias); e != nil {
		t.Fatal(e)
	}
	// Explicit permissive DACL, not an unreliable POSIX chmod on Windows.
	sid, e := winUserSID()
	if e != nil {
		t.Fatal(e)
	}
	txt, _ := u16("O:" + sid + "D:P(A;;FA;;;" + sid + ")(A;;FR;;;WD)")
	var sd uintptr
	r, _, callErr := convertSD.Call(uintptr(unsafe.Pointer(txt)), 1, uintptr(unsafe.Pointer(&sd)), 0)
	if r == 0 {
		t.Fatal(callErr)
	}
	defer syscall.LocalFree(syscall.Handle(sd))
	sa := syscall.SecurityAttributes{Length: uint32(unsafe.Sizeof(syscall.SecurityAttributes{})), SecurityDescriptor: sd}
	bad := filepath.Join(d, "wide")
	wp, _ := u16(bad)
	h, e := syscall.CreateFile(wp, syscall.GENERIC_WRITE, 0, &sa, syscall.CREATE_NEW, 0, 0)
	if e != nil {
		t.Fatal(e)
	}
	syscall.CloseHandle(h)
	if x, e := openPrivateExisting(bad, false); e == nil {
		x.Close()
		t.Fatal("additional ACL grant accepted")
	}
	if _, e := winPath(p+":alternate", false); e == nil {
		t.Fatal("alternate data stream accepted")
	}
	if x, e := openPrivateExisting(d, false); e == nil {
		x.Close()
		t.Fatal("directory accepted as file")
	}
}
func TestWindowsProtectedReparse(t *testing.T) {
	d := winFixture(t)
	if e := createPrivateDir(d); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(d, "good")
	f, e := createPrivateFile(p)
	if e != nil {
		t.Fatal(e)
	}
	f.Close()
	link := filepath.Join(d, "link")
	if e = os.Symlink(p, link); e != nil {
		t.Skipf("BLOCKED: native symlink creation: %v", e)
	}
	if x, e := openPrivateExisting(link, false); e == nil {
		x.Close()
		t.Fatal("reparse file accepted")
	}
	alias := filepath.Join(filepath.Dir(d), "aliasdir")
	if e = os.Symlink(d, alias); e != nil {
		t.Skipf("BLOCKED: native directory symlink creation: %v", e)
	}
	if x, e := openPrivateExisting(filepath.Join(alias, "good"), false); e == nil {
		x.Close()
		t.Fatal("reparse ancestor accepted")
	}
}
func TestWindowsProtectedJournal(t *testing.T) {
	d := winFixture(t)
	s, e := CreateJournalStore(d, winKey, nil)
	if e != nil {
		t.Fatal(e)
	}
	m := winMeta()
	if e = s.SaveMeta(m); e != nil {
		t.Fatal(e)
	}
	for i := uint64(1); i <= 3; i++ {
		if e = s.Append(StoredMsg{i, []byte{byte(i)}}); e != nil {
			t.Fatal(e)
		}
	}
	m.MaxTx = 2
	m.AckIn = 2
	if e = s.SaveMeta(m); e != nil {
		t.Fatal(e)
	}
	if e = s.Compact(); e != nil {
		t.Fatal(e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = OpenJournalStore(d, winKey, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	got, q, e := s.Load()
	if e != nil || got == nil || *got != m || len(q) != 1 || q[0].Seq != 3 || !bytes.Equal(q[0].Data, []byte{3}) {
		t.Fatal(got, q, e)
	}
	m.MaxTx = 3
	m.AckIn = 3
	if e = s.SaveMeta(m); e != nil {
		t.Fatal(e)
	}
	if e = s.Compact(); e != nil {
		t.Fatal(e)
	}
	if e = s.Append(StoredMsg{4, []byte("next")}); e != nil {
		t.Fatal(e)
	}
	s.Close()
	s, e = OpenJournalStore(d, winKey, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	_, q, e = s.Load()
	if e != nil || len(q) != 1 || q[0].Seq != 4 || string(q[0].Data) != "next" {
		t.Fatal(q, e)
	}
}
func TestWindowsStorageChild(t *testing.T) {
	mode := os.Getenv("HV_WIN_CHILD")
	if mode == "" {
		return
	}
	d := os.Getenv("HV_WIN_DIR")
	if strings.HasPrefix(mode, "compact:") {
		j, e := OpenJournalStore(d, winKey, nil)
		if e != nil {
			t.Fatal(e)
		}
		j.base.writeFault = func(stage string) error {
			if stage == strings.TrimPrefix(mode, "compact:") {
				winCrash(t, stage)
			}
			return nil
		}
		if e = j.Compact(); e != nil {
			t.Fatal(e)
		}
		t.Fatal("missing compact crash boundary")
	}
	s, e := OpenProtectedStore(d, winKey)
	if mode == "lock" {
		if e == nil {
			s.Close()
			t.Fatal("writer accepted")
		}
		if !errors.Is(e, syscall.Errno(32)) {
			t.Fatal("expected sharing violation", e)
		}
		return
	}
	if e != nil {
		t.Fatal(e)
	}
	s.writeFault = func(stage string) error {
		if stage == mode {
			winCrash(t, stage)
		}
		return nil
	}
	if e = s.Append(StoredMsg{2, []byte("new")}); e != nil {
		t.Fatal(e)
	}
	t.Fatal("missing crash boundary")
}
func TestWindowsProtectedCrash(t *testing.T) {
	for _, stage := range winStages {
		t.Run(stage, func(t *testing.T) {
			d := winFixture(t)
			s, e := CreateProtectedStore(d, winKey)
			if e != nil {
				t.Fatal(e)
			}
			if e = s.SaveMeta(winMeta()); e != nil {
				t.Fatal(e)
			}
			if e = s.Append(StoredMsg{1, []byte("old")}); e != nil {
				t.Fatal(e)
			}
			s.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsStorageChild$")
			cmd.Env = append(os.Environ(), "HV_WIN_CHILD="+stage, "HV_WIN_DIR="+d)
			b, e := cmd.CombinedOutput()
			var ee *exec.ExitError
			if !errors.As(e, &ee) || ee.ExitCode() != 77 || !bytes.Contains(b, []byte("HV_CRASH_BOUNDARY="+stage)) {
				t.Fatalf("unexpected crash: %v %s", e, b)
			}
			s, e = OpenProtectedStore(d, winKey)
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			_, q, e := s.Load()
			want := 1
			if stage == "after-rename" || stage == "directory-sync" || stage == "after-directory-sync" {
				want = 2
			}
			if e != nil || len(q) != want || string(q[0].Data) != "old" || (want == 2 && string(q[1].Data) != "new") {
				t.Fatal(q, e)
			}
			if e = s.Append(StoredMsg{uint64(want + 1), []byte("continued")}); e != nil {
				t.Fatal(e)
			}
		})
	}
}

func winCrash(t *testing.T, stage string) {
	t.Helper()
	fmt.Println("HV_CRASH_BOUNDARY=" + stage)
	h, e := syscall.GetCurrentProcess()
	if e != nil {
		t.Fatal(e)
	}
	if e = syscall.TerminateProcess(h, 77); e != nil {
		t.Fatal(e)
	}
	panic("TerminateProcess returned")
}
func TestWindowsProtectedJournalCrash(t *testing.T) {
	stages := append([]string{"compact-create", "compact-copy", "compact-synced", "compact-dir-synced"}, winStages...)
	stages = append(stages, "compact-committed", "compact-cleaned")
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			d := winFixture(t)
			j, e := CreateJournalStore(d, winKey, nil)
			if e != nil {
				t.Fatal(e)
			}
			m := winMeta()
			if e = j.SaveMeta(m); e != nil {
				t.Fatal(e)
			}
			for i := uint64(1); i <= 3; i++ {
				if e = j.Append(StoredMsg{i, []byte{byte(i)}}); e != nil {
					t.Fatal(e)
				}
			}
			m.MaxTx = 2
			m.AckIn = 2
			if e = j.SaveMeta(m); e != nil {
				t.Fatal(e)
			}
			if e = j.Close(); e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsStorageChild$")
			cmd.Env = append(os.Environ(), "HV_WIN_CHILD=compact:"+stage, "HV_WIN_DIR="+d)
			b, e := cmd.CombinedOutput()
			var ee *exec.ExitError
			if !errors.As(e, &ee) || ee.ExitCode() != 77 || !bytes.Contains(b, []byte("HV_CRASH_BOUNDARY="+stage)) {
				t.Fatalf("unexpected compact crash: %v %s", e, b)
			}
			j, e = OpenJournalStore(d, winKey, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer j.Close()
			got, q, e := j.Load()
			if e != nil || got == nil || *got != m || len(q) != 1 || q[0].Seq != 3 || !bytes.Equal(q[0].Data, []byte{3}) {
				t.Fatal(got, q, e)
			}
			if e = j.Append(StoredMsg{4, []byte("continued")}); e != nil {
				t.Fatal(e)
			}
		})
	}
}
