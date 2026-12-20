package channel

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
)

// ProtectedStore is an experimental, single-writer encrypted snapshot store.
// A dedicated uniformly random 32-byte key is required per endpoint store.
// It does not prevent rollback of a complete authentic snapshot. No plaintext
// fallback. Full snapshots trade throughput for a simple atomic commit boundary.
const protectedHeader = "EVA-HV-STORE-1\n"
const protectedLimit = 32 << 20
const protectedMaxWrites = uint64(1)<<32 - 1

// Anchor must be monotonic, durably advanced, and dedicated to one store in
// an independently protected rollback domain. No production provider is supplied.
type Anchor interface {
	Load() (uint64, error)
	Advance(uint64) error
}

var ErrRollback = errors.New("channel: protected store rollback or anchor mismatch")

var ErrProtectedPlatform = errors.New("channel: protected store unsupported on this platform")

type protectedSnapshot struct {
	Meta     *Meta
	Out      []StoredMsg
	Writes   uint64
	Anchored bool `json:",omitempty"`
}
type ProtectedStore struct {
	mu     sync.Mutex
	dir    string
	lock   *os.File
	a      cipher.AEAD
	anchor Anchor
	state  protectedSnapshot
	failed error
	closed bool
	// Test-only, per-instance boundary injection; never set by production callers.
	writeFault func(string) error
}

// CreateProtectedStore requires a new directory. It never replaces existing state.
func CreateProtectedStore(dir string, key []byte) (*ProtectedStore, error) {
	return CreateProtectedStoreWithAnchor(dir, key, nil)
}

// CreateProtectedStoreWithAnchor requires a fresh dedicated anchor at zero.
func CreateProtectedStoreWithAnchor(dir string, key []byte, anchor Anchor) (*ProtectedStore, error) {
	if anchor != nil {
		n, err := anchor.Load()
		if err != nil {
			return nil, err
		}
		if n != 0 {
			return nil, ErrRollback
		}
	}
	if err := createPrivateDir(dir); err != nil {
		return nil, err
	}
	s, err := openProtected(dir, key, anchor)
	if err != nil {
		return nil, err
	}
	if err = s.write(protectedSnapshot{Anchored: anchor != nil}); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// OpenProtectedStore requires existing authenticated state. Missing state is an error.
func OpenProtectedStore(dir string, key []byte) (*ProtectedStore, error) {
	return OpenProtectedStoreWithAnchor(dir, key, nil)
}

// OpenProtectedStoreWithAnchor refuses an anchored snapshot without its anchor.
func OpenProtectedStoreWithAnchor(dir string, key []byte, anchor Anchor) (*ProtectedStore, error) {
	s, err := openProtected(dir, key, anchor)
	if err != nil {
		return nil, err
	}
	if err = s.read(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}
func openProtected(dir string, key []byte, anchor Anchor) (*ProtectedStore, error) {
	if len(key) != 32 {
		return nil, errors.New("channel: expected dedicated 32-byte store key")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := checkPrivate(dir, true); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	a, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	lock, err := lockProtected(dir)
	if err != nil {
		return nil, err
	}
	return &ProtectedStore{dir: dir, lock: lock, a: a, anchor: anchor}, nil
}
func (s *ProtectedStore) read() error {
	p := filepath.Join(s.dir, "state.ehv")
	f, err := openPrivateExisting(p, false)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, protectedLimit+1))
	if err != nil {
		return err
	}
	if len(b) > protectedLimit || !bytes.HasPrefix(b, []byte(protectedHeader)) {
		return errors.New("channel: invalid protected store envelope")
	}
	plain, err := s.a.Open(nil, nil, b[len(protectedHeader):], []byte(protectedHeader))
	if err != nil {
		return errors.New("channel: protected store authentication failed")
	}
	defer clear(plain)
	var v protectedSnapshot
	d := json.NewDecoder(bytes.NewReader(plain))
	d.DisallowUnknownFields()
	if err = d.Decode(&v); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("channel: trailing snapshot data")
	}
	if err = validateSnapshot(v); err != nil {
		return err
	}
	if v.Anchored != (s.anchor != nil) {
		return ErrRollback
	}
	if s.anchor != nil {
		n, err := s.anchor.Load()
		if err != nil {
			return err
		}
		if v.Writes < n || v.Writes-n > 1 {
			return ErrRollback
		}
		// Disk commit precedes anchor advance. Recover the one permitted crash gap.
		if n < v.Writes {
			if err = s.anchor.Advance(v.Writes); err != nil {
				return err
			}
		}
	}
	s.state = v
	return nil
}
func validateSnapshot(v protectedSnapshot) error {
	if v.Writes == 0 || v.Writes > protectedMaxWrites {
		return errors.New("channel: invalid snapshot write counter")
	}
	if v.Meta == nil {
		if len(v.Out) != 0 {
			return errors.New("channel: orphan outbound records")
		}
		return nil
	}
	m := v.Meta
	if m.Version != 1 || m.AckIn > m.MaxTx || m.AckIn == math.MaxUint64 || m.Committed == math.MaxUint64 || len(v.Out) > 65536 {
		return errors.New("channel: invalid snapshot metadata")
	}
	last := m.AckIn
	total := 0
	for _, r := range v.Out {
		if r.Seq != last+1 || r.Seq == math.MaxUint64 || len(r.Data) > MaxPayload {
			return errors.New("channel: invalid snapshot sequence")
		}
		last = r.Seq
		total += len(r.Data)
		if total > 16<<20 {
			return ErrTooLarge
		}
	}
	if m.MaxTx > last {
		return errors.New("channel: attempted boundary exceeds queue")
	}
	return nil
}
func (s *ProtectedStore) write(v protectedSnapshot) error {
	if s.closed {
		return ErrClosed
	}
	if s.failed != nil {
		return s.failed
	}
	if s.state.Writes >= protectedMaxWrites {
		return ErrExhausted
	}
	if s.anchor != nil {
		n, err := s.anchor.Load()
		if err != nil {
			s.failed = err
			return err
		}
		if n != s.state.Writes {
			s.failed = ErrRollback
			return s.failed
		}
	}
	v.Writes = s.state.Writes + 1
	if err := validateSnapshot(v); err != nil {
		return err
	}
	plain, err := json.Marshal(v)
	if err != nil {
		return err
	}
	defer clear(plain)
	if len(plain)+len(protectedHeader)+s.a.Overhead() > protectedLimit {
		return ErrTooLarge
	}
	b := s.a.Seal([]byte(protectedHeader), nil, plain, []byte(protectedHeader))
	if err = s.atomicWrite(b); err != nil {
		s.failed = fmt.Errorf("channel: protected store write failed: %w", err)
		return s.failed
	}
	if s.anchor != nil {
		if err = s.anchor.Advance(v.Writes); err != nil {
			s.failed = fmt.Errorf("channel: anchor advance: %w", err)
			return s.failed
		}
	}
	s.state = v
	return nil
}
func (s *ProtectedStore) fault(stage string) error {
	if s.writeFault != nil {
		return s.writeFault(stage)
	}
	return nil
}
func (s *ProtectedStore) atomicWrite(b []byte) error {
	if err := s.fault("create"); err != nil {
		return err
	}
	f, err := createPrivateTemp(s.dir)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	var n int
	if err = s.fault("write"); err == nil {
		n, err = f.Write(b)
	}
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err == nil {
		if err = s.fault("file-sync"); err == nil {
			err = f.Sync()
		}
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = s.fault("after-file-sync")
	}
	if err != nil {
		return err
	}
	if err = s.fault("rename"); err != nil {
		return err
	}
	if err = replacePrivate(f.Name(), filepath.Join(s.dir, "state.ehv")); err != nil {
		return err
	}
	if err = s.fault("after-rename"); err != nil {
		return err
	}
	if err = s.fault("directory-sync"); err != nil {
		return err
	}
	if err = syncPrivateDir(s.dir); err != nil {
		return err
	}
	return s.fault("after-directory-sync")
}
func (s *ProtectedStore) Load() (*Meta, []StoredMsg, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, nil, ErrClosed
	}
	if s.failed != nil {
		return nil, nil, s.failed
	}
	if s.state.Meta == nil {
		return nil, nil, nil
	}
	m := *s.state.Meta
	out := make([]StoredMsg, len(s.state.Out))
	for i, r := range s.state.Out {
		out[i] = StoredMsg{r.Seq, bytes.Clone(r.Data)}
	}
	return &m, out, nil
}
func (s *ProtectedStore) SaveMeta(m Meta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.state
	if old := v.Meta; old != nil {
		if m.ID != old.ID || m.Binding != old.Binding || m.Inc != old.Inc || m.Initiator != old.Initiator || m.Ordinal < old.Ordinal || m.AckIn < old.AckIn || m.Committed < old.Committed || m.MaxTx < old.MaxTx {
			return errors.New("channel: metadata regression")
		}
	}
	i := 0
	for i < len(v.Out) && v.Out[i].Seq <= m.AckIn {
		i++
	}
	if i > 0 {
		v.Out = append([]StoredMsg(nil), v.Out[i:]...)
	}
	v.Meta = &m
	return s.write(v)
}
func (s *ProtectedStore) Append(m StoredMsg) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.state
	if v.Meta == nil {
		return errors.New("channel: metadata required before append")
	}
	v.Out = append(append([]StoredMsg(nil), v.Out...), StoredMsg{m.Seq, bytes.Clone(m.Data)})
	return s.write(v)
}
func (s *ProtectedStore) Truncate(acked uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if s.failed != nil {
		return s.failed
	}
	if s.state.Meta == nil || acked > s.state.Meta.AckIn {
		return errors.New("channel: unpersisted ACK")
	}
	return nil
}
func (s *ProtectedStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.lock.Close()
}
