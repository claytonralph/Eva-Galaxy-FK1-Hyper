package channel

// Experimental alternative to ProtectedStore. The authenticated manifest is
// the commit point; accepted ciphertext history is never silently discarded.
// A fresh dedicated key and directory are mandatory. No automatic format migration.
import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
)

const journalHeader = "EVA-HV-JOURNAL-1\n"
const journalLimit = 256 << 20
const journalMaxWrites = uint64(1) << 30

type journalManifest struct {
	Meta     *Meta
	Writes   uint64
	End      int64
	High     uint64
	Root     [32]byte
	Anchored bool
	Base     uint64    `json:",omitempty"`
	BaseRoot *[32]byte `json:",omitempty"`
	Slot     uint8     `json:",omitempty"`
}

// JournalStore is opt-in. The existing snapshot store remains the default.
// Each active log is bounded; compaction only removes durably acknowledged history.
// Retained records remain encrypted.
type JournalStore struct {
	base     *ProtectedStore // shared private directory, lock, AEAD and atomic writer
	log      *os.File
	manifest journalManifest
	out      []StoredMsg
}

var _ Store = (*JournalStore)(nil)

func CreateJournalStore(dir string, key []byte, anchor Anchor) (*JournalStore, error) {
	if anchor != nil {
		n, e := anchor.Load()
		if e != nil {
			return nil, e
		}
		if n != 0 {
			return nil, ErrRollback
		}
	}
	if e := createPrivateDir(dir); e != nil {
		return nil, e
	}
	b, e := openProtected(dir, key, anchor)
	if e != nil {
		return nil, e
	}
	f, e := createPrivateFile(filepath.Join(b.dir, "journal.ehv"))
	if e != nil {
		b.Close()
		return nil, e
	}
	s := &JournalStore{base: b, log: f}
	if e = f.Sync(); e == nil {
		e = syncPrivateDir(b.dir)
	}
	if e == nil {
		e = s.commit(journalManifest{Anchored: anchor != nil})
	}
	if e != nil {
		s.Close()
		return nil, e
	}
	return s, nil
}

func OpenJournalStore(dir string, key []byte, anchor Anchor) (*JournalStore, error) {
	b, e := openProtected(dir, key, anchor)
	if e != nil {
		return nil, e
	}
	s := &JournalStore{base: b}
	if e = s.recover(); e != nil {
		s.Close()
		return nil, e
	}
	return s, nil
}

func (s *JournalStore) status() error {
	if s.base.closed {
		return ErrClosed
	}
	return s.base.failed
}
func (s *JournalStore) poison(e error) error { s.base.failed = e; return e }
func (s *JournalStore) check(v journalManifest, out []StoredMsg) error {
	if v.Writes == 0 || v.Writes > journalMaxWrites || v.End < 0 || v.End > journalLimit || v.High == math.MaxUint64 || v.Slot > 1 || v.Base > v.High || (v.Base == 0) != (v.BaseRoot == nil) {
		return ErrCorrupt
	}
	if v.Meta == nil {
		if v.High != 0 || v.End != 0 || v.Root != ([32]byte{}) || v.Base != 0 || v.Slot != 0 {
			return ErrCorrupt
		}
	} else {
		if v.Base > v.Meta.AckIn || v.High < v.Meta.AckIn || uint64(len(out)) != v.High-v.Meta.AckIn {
			return ErrCorrupt
		}
	}
	return validateSnapshot(protectedSnapshot{Meta: v.Meta, Out: out, Writes: v.Writes, Anchored: v.Anchored})
}
func (s *JournalStore) commit(v journalManifest) error {
	if e := s.status(); e != nil {
		return e
	}
	if s.manifest.Writes >= journalMaxWrites {
		return ErrExhausted
	}
	if a := s.base.anchor; a != nil {
		n, e := a.Load()
		if e != nil {
			return s.poison(e)
		}
		if n != s.manifest.Writes {
			return s.poison(ErrRollback)
		}
	}
	v.Writes = s.manifest.Writes + 1
	p, e := json.Marshal(v)
	if e != nil {
		return e
	}
	defer clear(p)
	b := s.base.a.Seal([]byte(journalHeader), nil, p, []byte(journalHeader))
	if e = s.base.atomicWrite(b); e != nil {
		return s.poison(e)
	}
	if a := s.base.anchor; a != nil {
		if e = a.Advance(v.Writes); e != nil {
			return s.poison(e)
		}
	}
	s.manifest = v
	return nil
}
func journalAD(seq uint64, root [32]byte) []byte {
	return append(binary.BigEndian.AppendUint64([]byte("EVA-HV-JOURNAL-RECORD-1"), seq), root[:]...)
}
func journalRoot(old [32]byte, record []byte) (r [32]byte) {
	h := sha256.New()
	h.Write(old[:])
	h.Write(record)
	copy(r[:], h.Sum(nil))
	return
}
func (s *JournalStore) recover() error {
	p := filepath.Join(s.base.dir, "state.ehv")
	f, e := openPrivateExisting(p, false)
	if e != nil {
		return e
	}
	b, e := io.ReadAll(io.LimitReader(f, 65537))
	f.Close()
	if e != nil {
		return e
	}
	if len(b) > 65536 || !bytes.HasPrefix(b, []byte(journalHeader)) {
		return ErrCorrupt
	}
	plain, e := s.base.a.Open(nil, nil, b[len(journalHeader):], []byte(journalHeader))
	if e != nil {
		return ErrCorrupt
	}
	defer clear(plain)
	var v journalManifest
	d := json.NewDecoder(bytes.NewReader(plain))
	d.DisallowUnknownFields()
	if e = d.Decode(&v); e != nil {
		return ErrCorrupt
	}
	if d.Decode(new(any)) != io.EOF {
		return ErrCorrupt
	}
	if v.Writes == 0 || v.Writes > journalMaxWrites || v.End < 0 || v.End > journalLimit || v.High == math.MaxUint64 || v.Slot > 1 || v.Base > v.High || (v.Base == 0) != (v.BaseRoot == nil) {
		return ErrCorrupt
	}
	if v.Anchored != (s.base.anchor != nil) {
		return ErrRollback
	}
	var anchorN uint64
	if a := s.base.anchor; a != nil {
		anchorN, e = a.Load()
		if e != nil {
			return e
		}
		if v.Writes < anchorN || v.Writes-anchorN > 1 {
			return ErrRollback
		}
	}
	p = s.logPath(v.Slot)
	s.log, e = openPrivateExisting(p, true)
	if e != nil {
		return e
	}
	st, e := s.log.Stat()
	if e != nil {
		return e
	}
	if st.Size() < v.End {
		return ErrCorrupt
	}
	var root [32]byte
	if v.BaseRoot != nil {
		root = *v.BaseRoot
	}
	seq := v.Base
	var off int64
	total := 0
	for off < v.End {
		var hdr [4]byte
		if v.End-off < 4 {
			return ErrCorrupt
		}
		if _, e = io.ReadFull(s.log, hdr[:]); e != nil {
			return ErrCorrupt
		}
		n := int64(binary.BigEndian.Uint32(hdr[:]))
		if n < int64(s.base.a.Overhead()) || n > int64(MaxPayload+s.base.a.Overhead()) || n > v.End-off-4 {
			return ErrCorrupt
		}
		record := make([]byte, 4+int(n))
		copy(record, hdr[:])
		if _, e = io.ReadFull(s.log, record[4:]); e != nil {
			return ErrCorrupt
		}
		seq++
		data, e := s.base.a.Open(nil, nil, record[4:], journalAD(seq, root))
		if e != nil {
			return ErrCorrupt
		}
		root = journalRoot(root, record)
		off += int64(len(record))
		if v.Meta == nil || seq > v.Meta.AckIn {
			total += len(data)
			if total > 16<<20 || len(s.out) >= 65536 {
				clear(data)
				return ErrCorrupt
			}
			s.out = append(s.out, StoredMsg{seq, data})
		} else {
			clear(data)
		}
	}
	if seq != v.High || root != v.Root {
		return ErrCorrupt
	}
	if e = s.check(v, s.out); e != nil {
		return e
	}
	// Only bytes beyond the authenticated commit point are unaccepted.
	if st.Size() > v.End {
		if e = s.log.Truncate(v.End); e != nil {
			return e
		}
		if e = s.log.Sync(); e != nil {
			return e
		}
	}
	if a := s.base.anchor; a != nil && anchorN < v.Writes {
		if e = a.Advance(v.Writes); e != nil {
			return e
		}
	}
	s.manifest = v
	return s.removeInactive()
}
func (s *JournalStore) Load() (*Meta, []StoredMsg, error) {
	s.base.mu.Lock()
	defer s.base.mu.Unlock()
	if e := s.status(); e != nil {
		return nil, nil, e
	}
	if s.manifest.Meta == nil {
		return nil, nil, nil
	}
	m := *s.manifest.Meta
	out := make([]StoredMsg, len(s.out))
	for i, r := range s.out {
		out[i] = StoredMsg{r.Seq, bytes.Clone(r.Data)}
	}
	return &m, out, nil
}
func (s *JournalStore) SaveMeta(m Meta) error {
	s.base.mu.Lock()
	defer s.base.mu.Unlock()
	if e := s.status(); e != nil {
		return e
	}
	v := s.manifest
	if o := v.Meta; o != nil && (m.ID != o.ID || m.Binding != o.Binding || m.Inc != o.Inc || m.Initiator != o.Initiator || m.Ordinal < o.Ordinal || m.AckIn < o.AckIn || m.Committed < o.Committed || m.MaxTx < o.MaxTx) {
		return errors.New("channel: metadata regression")
	}
	i := 0
	for i < len(s.out) && s.out[i].Seq <= m.AckIn {
		i++
	}
	out := s.out[i:]
	v.Meta = &m
	v.Writes++
	if e := s.check(v, out); e != nil {
		return e
	}
	if e := s.commit(v); e != nil {
		return e
	}
	for _, r := range s.out[:i] {
		clear(r.Data)
	}
	s.out = append([]StoredMsg(nil), out...)
	return nil
}
func (s *JournalStore) Append(m StoredMsg) error {
	s.base.mu.Lock()
	defer s.base.mu.Unlock()
	if e := s.status(); e != nil {
		return e
	}
	v := s.manifest
	if v.Meta == nil || m.Seq != v.High+1 || len(m.Data) > MaxPayload {
		return ErrCorrupt
	}
	if v.Writes >= journalMaxWrites {
		return ErrExhausted
	}
	v.High = m.Seq
	v.Writes++
	out := append(append([]StoredMsg(nil), s.out...), StoredMsg{m.Seq, bytes.Clone(m.Data)})
	if e := s.check(v, out); e != nil {
		return e
	}
	n := len(m.Data) + s.base.a.Overhead()
	if v.End+int64(4+n) > journalLimit {
		if s.manifest.Meta.AckIn == s.manifest.Base {
			return ErrExhausted
		}
		if e := s.compactLocked(); e != nil {
			return e
		}
		v = s.manifest
		if v.Writes >= journalMaxWrites || v.End+int64(4+n) > journalLimit {
			return ErrExhausted
		}
		v.High = m.Seq
		v.Writes++
	}
	r := binary.BigEndian.AppendUint32(nil, uint32(n))
	r = s.base.a.Seal(r, nil, m.Data, journalAD(m.Seq, v.Root))
	v.Root = journalRoot(v.Root, r)
	if e := s.base.fault("journal-write"); e != nil {
		return s.poison(e)
	}
	written, e := s.log.WriteAt(r, v.End)
	if e != nil {
		return s.poison(e)
	}
	if written != len(r) {
		return s.poison(io.ErrShortWrite)
	}
	if e = s.log.Sync(); e != nil {
		return s.poison(e)
	}
	if e = s.base.fault("journal-synced"); e != nil {
		return s.poison(e)
	}
	v.End += int64(len(r))
	if e = s.commit(v); e != nil {
		return s.poison(fmt.Errorf("channel: journal commit: %w", e))
	}
	s.out = out
	return nil
}
func (s *JournalStore) Truncate(acked uint64) error {
	s.base.mu.Lock()
	defer s.base.mu.Unlock()
	if e := s.status(); e != nil {
		return e
	}
	if s.manifest.Meta == nil || acked > s.manifest.Meta.AckIn {
		return ErrCorrupt
	}
	return nil
}
func (s *JournalStore) Close() error {
	s.base.mu.Lock()
	defer s.base.mu.Unlock()
	if s.base.closed {
		return nil
	}
	s.base.closed = true
	for _, r := range s.out {
		clear(r.Data)
	}
	s.out = nil
	var e error
	if s.log != nil {
		e = s.log.Close()
	}
	return errors.Join(e, s.base.lock.Close())
}
