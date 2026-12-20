//go:build linux || darwin

package channel

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func journalFixture(t *testing.T, a Anchor) (*JournalStore, string, []byte, Meta) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "journal")
	key := bytes.Repeat([]byte{9}, 32)
	s, e := CreateJournalStore(dir, key, a)
	if e != nil {
		t.Fatal(e)
	}
	m := Meta{Version: 1, ID: ChannelID{1}, Inc: Incarnation{2}, Binding: [32]byte{3}}
	if e = s.SaveMeta(m); e != nil {
		t.Fatal(e)
	}
	return s, dir, key, m
}
func TestJournalRoundTrip(t *testing.T) {
	s, d, k, m := journalFixture(t, nil)
	p := []byte("synthetic secret payload")
	for i := uint64(1); i <= 3; i++ {
		if e := s.Append(StoredMsg{i, p}); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := OpenJournalStore(d, k, nil); e == nil {
		t.Fatal("second writer")
	}
	m.MaxTx = 2
	m.AckIn = 2
	if e := s.SaveMeta(m); e != nil {
		t.Fatal(e)
	}
	if e := s.Truncate(3); e == nil {
		t.Fatal("unpersisted ack")
	}
	s.Close()
	if _, e := OpenProtectedStore(d, k); e == nil {
		t.Fatal("wrong format")
	}
	if _, e := OpenJournalStore(d, make([]byte, 32), nil); e == nil {
		t.Fatal("wrong key")
	}
	for _, name := range []string{"state.ehv", "journal.ehv"} {
		b, _ := os.ReadFile(filepath.Join(d, name))
		if bytes.Contains(b, p) {
			t.Fatal("plaintext")
		}
	}
	s, e := OpenJournalStore(d, k, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	got, out, e := s.Load()
	if e != nil || *got != m || len(out) != 1 || out[0].Seq != 3 || !bytes.Equal(out[0].Data, p) {
		t.Fatal(got, out, e)
	}
	out[0].Data[0] = 0
	_, out, e = s.Load()
	if e != nil || !bytes.Equal(out[0].Data, p) {
		t.Fatal("alias")
	}
	m.Binding[0]++
	if e = s.SaveMeta(m); e == nil {
		t.Fatal("identity change")
	}
	if e = s.Append(StoredMsg{5, p}); e == nil {
		t.Fatal("sequence gap")
	}
}
func TestJournalTamper(t *testing.T) {
	for _, kind := range []string{"middle", "final", "truncate", "swap", "missing-log", "missing-meta", "meta-bit", "ack-history", "permissions"} {
		t.Run(kind, func(t *testing.T) {
			s, d, k, m := journalFixture(t, nil)
			for i := uint64(1); i <= 3; i++ {
				if e := s.Append(StoredMsg{i, []byte("abc")}); e != nil {
					t.Fatal(e)
				}
			}
			m.AckIn = 1
			m.MaxTx = 1
			if e := s.SaveMeta(m); e != nil {
				t.Fatal(e)
			}
			s.Close()
			p := filepath.Join(d, "journal.ehv")
			q := filepath.Join(d, "state.ehv")
			b, _ := os.ReadFile(p)
			n := len(b) / 3
			var e error
			switch kind {
			case "middle":
				b[n+5] ^= 1
				e = os.WriteFile(p, b, 0600)
			case "final":
				b[len(b)-1] ^= 1
				e = os.WriteFile(p, b, 0600)
			case "truncate":
				e = os.Truncate(p, int64(n*2))
			case "swap":
				copy(b[:n], b[n:2*n])
				e = os.WriteFile(p, b, 0600)
			case "missing-log":
				e = os.Remove(p)
			case "missing-meta":
				e = os.Remove(q)
			case "meta-bit":
				b, _ = os.ReadFile(q)
				b[len(b)-1] ^= 1
				e = os.WriteFile(q, b, 0600)
			case "ack-history":
				b[6] ^= 1
				e = os.WriteFile(p, b, 0600)
			case "permissions":
				e = os.Chmod(p, 0644)
			}
			if e != nil {
				t.Fatal(e)
			}
			if r, e := OpenJournalStore(d, k, nil); e == nil {
				r.Close()
				t.Fatal("damage accepted")
			}
		})
	}
}
func TestJournalCrashBoundaries(t *testing.T) {
	for _, stage := range []string{"journal-write", "journal-synced", "create", "write", "file-sync", "after-file-sync", "rename", "after-rename", "directory-sync", "after-directory-sync"} {
		t.Run(stage, func(t *testing.T) {
			s, d, k, _ := journalFixture(t, nil)
			if e := s.Append(StoredMsg{1, []byte("accepted")}); e != nil {
				t.Fatal(e)
			}
			s.base.writeFault = func(got string) error {
				if got == stage {
					return errors.New("injected")
				}
				return nil
			}
			if e := s.Append(StoredMsg{2, []byte("uncertain")}); e == nil {
				t.Fatal("fault ignored")
			}
			if e := s.Append(StoredMsg{2, nil}); e == nil {
				t.Fatal("not poisoned")
			}
			s.Close()
			s, e := OpenJournalStore(d, k, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			_, out, e := s.Load()
			want := 1
			if stage == "after-rename" || stage == "directory-sync" || stage == "after-directory-sync" {
				want = 2
			}
			if e != nil || len(out) != want || string(out[0].Data) != "accepted" {
				t.Fatal(out, e)
			}
			if e = s.Append(StoredMsg{uint64(want + 1), []byte("next")}); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestJournalAnchor(t *testing.T) {
	a := &testAnchor{}
	s, d, k, _ := journalFixture(t, a)
	p := filepath.Join(d, "state.ehv")
	old, _ := os.ReadFile(p)
	if e := s.Append(StoredMsg{1, []byte("one")}); e != nil {
		t.Fatal(e)
	}
	now, _ := os.ReadFile(p)
	s.Close()
	if _, e := OpenJournalStore(d, k, nil); !errors.Is(e, ErrRollback) {
		t.Fatal(e)
	}
	os.WriteFile(p, old, 0600)
	if _, e := OpenJournalStore(d, k, a); !errors.Is(e, ErrRollback) {
		t.Fatal(e)
	}
	os.WriteFile(p, now, 0600)
	s, e := OpenJournalStore(d, k, a)
	if e != nil {
		t.Fatal(e)
	}
	a.fail = true
	if e = s.Append(StoredMsg{2, []byte("two")}); e == nil {
		t.Fatal("advance ignored")
	}
	s.Close()
	a.fail = false
	s, e = OpenJournalStore(d, k, a)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	_, out, e := s.Load()
	if e != nil || len(out) != 2 || a.n != 4 {
		t.Fatal(out, a.n, e)
	}
}
func TestJournalBound(t *testing.T) {
	s, _, _, _ := journalFixture(t, nil)
	defer s.Close()
	s.manifest.End = journalLimit
	if e := s.Append(StoredMsg{1, nil}); !errors.Is(e, ErrExhausted) {
		t.Fatal(e)
	}
}
func TestJournalWriteAmplification(t *testing.T) {
	if os.Getenv("HV_STORAGE_BENCH") != "1" {
		t.Skip("opt-in measured comparison")
	}
	type closable interface {
		Store
		Close() error
	}
	for _, mode := range []string{"snapshot", "journal"} {
		t.Run(mode, func(t *testing.T) {
			d := filepath.Join(t.TempDir(), mode)
			k := make([]byte, 32)
			var s closable
			var e error
			if mode == "snapshot" {
				s, e = CreateProtectedStore(d, k)
			} else {
				s, e = CreateJournalStore(d, k, nil)
			}
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			m := Meta{Version: 1}
			if e = s.SaveMeta(m); e != nil {
				t.Fatal(e)
			}
			p := bytes.Repeat([]byte{42}, 128<<10)
			for i := uint64(1); i <= 32; i++ {
				if e = s.Append(StoredMsg{i, p}); e != nil {
					t.Fatal(e)
				}
			}
			start := time.Now()
			var written int64
			for i := uint64(1); i <= 32; i++ {
				m.MaxTx = i
				if e = s.SaveMeta(m); e != nil {
					t.Fatal(e)
				}
				st, e := os.Stat(filepath.Join(d, "state.ehv"))
				if e != nil {
					t.Fatal(e)
				}
				written += st.Size()
			}
			fmt.Printf("MODE=%s metadata_updates=32 queued_bytes=%d elapsed=%s manifest_bytes_written=%d\n", mode, 32*len(p), time.Since(start), written)
		})
	}
}

func TestJournalCrashHelper(t *testing.T) {
	stage := os.Getenv("HV_JOURNAL_CRASH_STAGE")
	if stage == "" {
		return
	}
	s, e := OpenJournalStore(os.Getenv("HV_JOURNAL_CRASH_DIR"), bytes.Repeat([]byte{9}, 32), nil)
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
	if e = s.Append(StoredMsg{2, []byte("new")}); e != nil {
		t.Fatal(e)
	}
	t.Fatal("boundary not reached")
}
func TestJournalProcessCrash(t *testing.T) {
	for _, stage := range append([]string{"journal-write", "journal-synced"}, faultStages...) {
		t.Run(stage, func(t *testing.T) {
			s, d, k, _ := journalFixture(t, nil)
			if e := s.Append(StoredMsg{1, []byte("old")}); e != nil {
				t.Fatal(e)
			}
			s.Close()
			cmd := exec.Command(os.Args[0], "-test.run=^TestJournalCrashHelper$")
			cmd.Env = append(os.Environ(), "HV_JOURNAL_CRASH_STAGE="+stage, "HV_JOURNAL_CRASH_DIR="+d)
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
			_, out, e := s.Load()
			want := 1
			if postRename(stage) {
				want = 2
			}
			if e != nil || len(out) != want || string(out[0].Data) != "old" {
				t.Fatal(out, e)
			}
			if want == 2 && string(out[1].Data) != "new" {
				t.Fatal(out)
			}
			if e = s.Append(StoredMsg{uint64(want + 1), []byte("continue")}); e != nil {
				t.Fatal(e)
			}
		})
	}
}
