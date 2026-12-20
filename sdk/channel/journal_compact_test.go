//go:build linux || darwin

package channel

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

func compactFixture(t *testing.T, a Anchor) (*JournalStore, string, []byte, Meta) {
	t.Helper()
	s, d, k, m := journalFixture(t, a)
	for i := uint64(1); i <= 3; i++ {
		if e := s.Append(StoredMsg{i, []byte{byte(i)}}); e != nil {
			t.Fatal(e)
		}
	}
	m.AckIn = 2
	m.MaxTx = 2
	if e := s.SaveMeta(m); e != nil {
		t.Fatal(e)
	}
	return s, d, k, m
}
func checkCompactState(t *testing.T, s *JournalStore, m Meta) {
	t.Helper()
	got, out, e := s.Load()
	if e != nil || got == nil || *got != m || len(out) != 1 || out[0].Seq != 3 || !bytes.Equal(out[0].Data, []byte{3}) {
		t.Fatal(got, out, e)
	}
}
func TestCompactRoundTrip(t *testing.T) {
	s, d, k, m := compactFixture(t, nil)
	old, e := os.ReadFile(s.logPath(0))
	if e != nil {
		t.Fatal(e)
	}
	root := s.manifest.Root
	if e = s.Compact(); e != nil {
		t.Fatal(e)
	}
	checkCompactState(t, s, m)
	now, e := os.ReadFile(s.logPath(1))
	if e != nil || !bytes.Equal(now, old[len(old)-len(now):]) || s.manifest.Root != root || s.manifest.Base != 2 || len(now) >= len(old) {
		t.Fatal("ciphertext changed", e)
	}
	if _, e = os.Stat(s.logPath(0)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
	s.Close()
	s, e = OpenJournalStore(d, k, nil)
	if e != nil {
		t.Fatal(e)
	}
	checkCompactState(t, s, m)
	m.MaxTx = 3
	m.AckIn = 3
	if e = s.SaveMeta(m); e != nil {
		t.Fatal(e)
	}
	if e = s.Compact(); e != nil {
		t.Fatal(e)
	}
	if s.manifest.End != 0 || s.manifest.Base != 3 || s.manifest.Slot != 0 {
		t.Fatal(s.manifest)
	}
	if e = s.Append(StoredMsg{4, []byte("next")}); e != nil {
		t.Fatal(e)
	}
	s.Close()
	s, e = OpenJournalStore(d, k, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	_, out, e := s.Load()
	if e != nil || len(out) != 1 || out[0].Seq != 4 || string(out[0].Data) != "next" {
		t.Fatal(out, e)
	}
}
func TestCompactCorruptPrefix(t *testing.T) {
	s, _, _, _ := compactFixture(t, nil)
	defer s.Close()
	b := []byte{0}
	if _, e := s.log.ReadAt(b, 5); e != nil {
		t.Fatal(e)
	}
	b[0] ^= 1
	if _, e := s.log.WriteAt(b, 5); e != nil {
		t.Fatal(e)
	}
	if e := s.Compact(); !errors.Is(e, ErrCorrupt) {
		t.Fatal(e)
	}
}
func TestCompactAnchor(t *testing.T) {
	a := &testAnchor{}
	s, d, k, m := compactFixture(t, a)
	old, e := os.ReadFile(filepath.Join(d, "state.ehv"))
	if e != nil {
		t.Fatal(e)
	}
	a.fail = true
	if e = s.Compact(); e == nil {
		t.Fatal("anchor failure ignored")
	}
	s.Close()
	a.fail = false
	s, e = OpenJournalStore(d, k, a)
	if e != nil {
		t.Fatal(e)
	}
	checkCompactState(t, s, m)
	s.Close()
	if e = os.WriteFile(filepath.Join(d, "state.ehv"), old, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = OpenJournalStore(d, k, a); !errors.Is(e, ErrRollback) {
		t.Fatal(e)
	}
}

var compactStages = append([]string{"compact-create", "compact-copy", "compact-synced", "compact-dir-synced"}, append(append([]string{}, faultStages...), "compact-committed", "compact-cleaned")...)

func TestCompactCrashHelper(t *testing.T) {
	stage := os.Getenv("HV_COMPACT_CRASH_STAGE")
	if stage == "" {
		return
	}
	s, e := OpenJournalStore(os.Getenv("HV_COMPACT_CRASH_DIR"), bytes.Repeat([]byte{9}, 32), nil)
	if e != nil {
		t.Fatal(e)
	}
	s.base.writeFault = func(at string) error {
		if at == stage {
			syscall.Kill(os.Getpid(), syscall.SIGKILL)
			panic("SIGKILL returned")
		}
		return nil
	}
	if e = s.Compact(); e != nil {
		t.Fatal(e)
	}
	t.Fatal("boundary not reached")
}
func TestCompactProcessCrash(t *testing.T) {
	for _, stage := range compactStages {
		t.Run(stage, func(t *testing.T) {
			s, d, k, m := compactFixture(t, nil)
			s.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestCompactCrashHelper$")
			cmd.Env = append(os.Environ(), "HV_COMPACT_CRASH_STAGE="+stage, "HV_COMPACT_CRASH_DIR="+d)
			e := cmd.Run()
			var ee *exec.ExitError
			if !errors.As(e, &ee) {
				t.Fatal(e)
			}
			st, ok := ee.Sys().(syscall.WaitStatus)
			if !ok || !st.Signaled() || st.Signal() != syscall.SIGKILL {
				t.Fatal(e)
			}
			s, e = OpenJournalStore(d, k, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			checkCompactState(t, s, m)
			want := uint64(0)
			if postRename(stage) || stage == "compact-committed" || stage == "compact-cleaned" {
				want = 2
			}
			if s.manifest.Base != want {
				t.Fatal(s.manifest)
			}
			if _, e = os.Stat(s.logPath(1 - s.manifest.Slot)); !errors.Is(e, os.ErrNotExist) {
				t.Fatal(e)
			}
			if e = s.Append(StoredMsg{4, []byte("continue")}); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestCompactInjectedFailures(t *testing.T) {
	for _, stage := range compactStages {
		t.Run(stage, func(t *testing.T) {
			s, d, k, m := compactFixture(t, nil)
			s.base.writeFault = func(at string) error {
				if at == stage {
					return errors.New("injected")
				}
				return nil
			}
			if e := s.Compact(); e == nil {
				t.Fatal("fault ignored")
			}
			if _, _, e := s.Load(); e == nil {
				t.Fatal("not poisoned")
			}
			s.Close()
			s, e := OpenJournalStore(d, k, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			checkCompactState(t, s, m)
		})
	}
}
func TestCompactPhysicalCapacity(t *testing.T) {
	if os.Getenv("HV_COMPACT_CAPACITY") != "1" {
		t.Skip("opt-in physical capacity test")
	}
	s, d, k, m := journalFixture(t, nil)
	p := bytes.Repeat([]byte{19}, 512<<10)
	var total int64
	for i := uint64(1); i <= 540; i++ {
		if e := s.Append(StoredMsg{i, p}); e != nil {
			t.Fatal(i, e)
		}
		total += int64(len(p))
		m.MaxTx = i
		m.AckIn = i
		if e := s.SaveMeta(m); e != nil {
			t.Fatal(i, e)
		}
	}
	if total <= journalLimit || s.manifest.Base == 0 {
		t.Fatal(total, s.manifest)
	}
	t.Logf("accepted_payload_bytes=%d base=%d active_ciphertext_bytes=%d", total, s.manifest.Base, s.manifest.End)
	s.Close()
	s, e := OpenJournalStore(d, k, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	got, out, e := s.Load()
	if e != nil || got == nil || *got != m || len(out) != 0 {
		t.Fatal(got, out, e)
	}
	if e = s.Append(StoredMsg{541, p}); e != nil {
		t.Fatal(e)
	}
}
