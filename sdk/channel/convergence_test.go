//go:build linux || darwin

package channel

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestConvergenceAcceptedLogCorruption(t *testing.T) {
	for _, kind := range []string{"middle", "accepted-final", "clean-truncation", "missing-log", "missing-meta", "meta-bitflip", "legacy"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			s, err := OpenFileStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err = s.Load(); err != nil {
				t.Fatal(err)
			}
			if err = s.SaveMeta(Meta{Version: 1}); err != nil {
				t.Fatal(err)
			}
			for i := uint64(1); i <= 3; i++ {
				if err = s.Append(StoredMsg{i, []byte("abc")}); err != nil {
					t.Fatal(err)
				}
			}
			s.Close()
			p := filepath.Join(dir, "out.log")
			m := filepath.Join(dir, "meta.json")
			b, _ := os.ReadFile(p)
			switch kind {
			case "middle":
				b[recHdr+3+recHdr] ^= 1
				err = os.WriteFile(p, b, 0600)
			case "accepted-final":
				err = os.Truncate(p, int64(len(b)-1))
			case "clean-truncation":
				err = os.Truncate(p, int64(len(b)-recHdr-3))
			case "missing-log":
				err = os.Remove(p)
			case "missing-meta":
				err = os.Remove(m)
			case "meta-bitflip":
				b, _ = os.ReadFile(m)
				b[len(b)/2] ^= 1
				err = os.WriteFile(m, b, 0600)
			case "legacy":
				err = os.WriteFile(m, []byte(`{"Version":1}`), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			r, _ := OpenFileStore(dir)
			defer r.Close()
			if _, _, err = r.Load(); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("accepted damage: %v", err)
			}
		})
	}
}

type testAnchor struct {
	n    uint64
	fail bool
}

func (a *testAnchor) Load() (uint64, error) { return a.n, nil }
func (a *testAnchor) Advance(n uint64) error {
	if a.fail {
		return errors.New("injected anchor failure")
	}
	if n < a.n {
		return ErrRollback
	}
	a.n = n
	return nil
}
func TestConvergenceProtectedAnchor(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	key := bytes.Repeat([]byte{9}, 32)
	a := &testAnchor{}
	s, err := CreateProtectedStoreWithAnchor(dir, key, a)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SaveMeta(Meta{Version: 1}); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "state.ehv")
	old, _ := os.ReadFile(p)
	if err = s.Append(StoredMsg{1, []byte("accepted")}); err != nil {
		t.Fatal(err)
	}
	current, _ := os.ReadFile(p)
	s.Close()
	if _, err = OpenProtectedStore(dir, key); !errors.Is(err, ErrRollback) {
		t.Fatal("anchor bypass", err)
	}
	if err = os.WriteFile(p, old, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenProtectedStoreWithAnchor(dir, key, a); !errors.Is(err, ErrRollback) {
		t.Fatal("rollback accepted", err)
	}
	if err = os.WriteFile(p, current, 0600); err != nil {
		t.Fatal(err)
	}
	s, err = OpenProtectedStoreWithAnchor(dir, key, a)
	if err != nil {
		t.Fatal(err)
	}
	a.fail = true
	if err = s.Append(StoredMsg{2, []byte("uncertain")}); err == nil {
		t.Fatal("anchor failure ignored")
	}
	if err = s.Append(StoredMsg{2, nil}); err == nil {
		t.Fatal("failed store reused")
	}
	s.Close()
	a.fail = false
	s, err = OpenProtectedStoreWithAnchor(dir, key, a)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, out, err := s.Load()
	if err != nil || len(out) != 2 || a.n != 4 {
		t.Fatal("one-step crash recovery", out, a.n, err)
	}
}

func TestConvergenceTornAppendAfterFullAck(t *testing.T) {
	dir := t.TempDir()
	s, _ := OpenFileStore(dir)
	if _, _, err := s.Load(); err != nil {
		t.Fatal(err)
	}
	m := Meta{Version: 1}
	if err := s.SaveMeta(m); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(StoredMsg{1, []byte("acked")}); err != nil {
		t.Fatal(err)
	}
	m.AckIn = 1
	m.MaxTx = 1
	if err := s.SaveMeta(m); err != nil {
		t.Fatal(err)
	}
	s.Close()
	p := filepath.Join(dir, "out.log")
	if err := os.WriteFile(p, []byte{1, 2, 3}, 0600); err != nil {
		t.Fatal(err)
	}
	s, _ = OpenFileStore(dir)
	defer s.Close()
	loaded, out, err := s.Load()
	if err != nil || *loaded != m || len(out) != 0 {
		t.Fatal(loaded, out, err)
	}
	if err = s.Append(StoredMsg{2, []byte("next")}); err != nil {
		t.Fatal(err)
	}
}
