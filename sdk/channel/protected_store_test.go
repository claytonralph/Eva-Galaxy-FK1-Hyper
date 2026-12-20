//go:build linux || darwin

package channel

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestProtectedStoreRoundTripAndTamper(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	key := bytes.Repeat([]byte{7}, 32)
	s, e := CreateProtectedStore(dir, key)
	if e != nil {
		t.Fatal(e)
	}
	m := Meta{Version: 1, ID: ChannelID{1}, Inc: Incarnation{2}, Initiator: true}
	if e = s.SaveMeta(m); e != nil {
		t.Fatal(e)
	}
	payload := []byte("synthetic-secret-marker-0123456789")
	if e = s.Append(StoredMsg{1, payload}); e != nil {
		t.Fatal(e)
	}
	if _, e = OpenProtectedStore(dir, key); e == nil {
		t.Fatal("concurrent writer accepted")
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "state.ehv")
	original, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(original, payload) {
		t.Fatal("plaintext found")
	}
	if _, e = OpenProtectedStore(dir, bytes.Repeat([]byte{8}, 32)); e == nil {
		t.Fatal("wrong key accepted")
	}
	s, e = OpenProtectedStore(dir, key)
	if e != nil {
		t.Fatal(e)
	}
	loaded, out, e := s.Load()
	if e != nil || *loaded != m || len(out) != 1 || !bytes.Equal(out[0].Data, payload) {
		t.Fatal("restore mismatch", e)
	}
	m.MaxTx = 1
	m.AckIn = 1
	if e = s.SaveMeta(m); e != nil {
		t.Fatal(e)
	}
	if e = s.Truncate(1); e != nil {
		t.Fatal(e)
	}
	s.Close()
	s, e = OpenProtectedStore(dir, key)
	if e != nil {
		t.Fatal(e)
	}
	_, out, e = s.Load()
	if e != nil || len(out) != 0 {
		t.Fatal("compaction mismatch", e)
	}
	s.Close()
	for _, bad := range [][]byte{original[:len(original)-1], append([]byte(nil), original...)} {
		if len(bad) == len(original) {
			bad[len(bad)-1] ^= 1
		}
		if e = os.WriteFile(path, bad, 0600); e != nil {
			t.Fatal(e)
		}
		if _, e = OpenProtectedStore(dir, key); e == nil {
			t.Fatal("corruption accepted")
		}
	}
	// Complete authentic rollback is deliberately not detected. Keep this negative test.
	if e = os.WriteFile(path, original, 0600); e != nil {
		t.Fatal(e)
	}
	s, e = OpenProtectedStore(dir, key)
	if e != nil {
		t.Fatal("rollback behaviour changed", e)
	}
	s.Close()
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if _, e = OpenProtectedStore(dir, key); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("missing state accepted", e)
	}
}
func TestRestoreRejectsAckForQueuedUnattempted(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	s, e := CreateProtectedStore(dir, make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	id := ChannelID{9}
	m := Meta{Version: 1, ID: id, Inc: Incarnation{1}, Initiator: true}
	if e = s.SaveMeta(m); e != nil {
		t.Fatal(e)
	}
	if e = s.Append(StoredMsg{1, []byte("queued")}); e != nil {
		t.Fatal(e)
	}
	c, e := newChannel(Config{ID: id, Store: s}, true)
	if e != nil {
		t.Fatal(e)
	}
	c.mu.Lock()
	e = c.handleLocked(nil, encode(typeAck, id, 1, nil))
	c.mu.Unlock()
	if !errors.Is(e, ErrViolation) {
		t.Fatal("ACK accepted for queued but unattempted message", e)
	}
}
func TestProtectedStoreRejectsInconsistentMetadata(t *testing.T) {
	s, e := CreateProtectedStore(filepath.Join(t.TempDir(), "s"), make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	m := Meta{Version: 1, ID: ChannelID{1}}
	if e = s.SaveMeta(m); e != nil {
		t.Fatal(e)
	}
	if e = s.Append(StoredMsg{2, []byte("gap")}); e == nil {
		t.Fatal("gap accepted")
	}
	m.MaxTx = 2
	if e = s.SaveMeta(m); e == nil {
		t.Fatal("invalid attempt accepted")
	}
	m.MaxTx = 0
	m.Binding[0] = 1
	if e = s.SaveMeta(m); e == nil {
		t.Fatal("peer binding changed")
	}
}
