package channel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
)

func (s *JournalStore) logPath(slot uint8) string {
	name := "journal.ehv"
	if slot == 1 {
		name = "journal-alt.ehv"
	}
	return filepath.Join(s.base.dir, name)
}
func (s *JournalStore) syncDir() error { return syncPrivateDir(s.base.dir) }

// Only invoked under the exclusive lock after the active manifest and log
// have been authenticated (or successfully committed). Never follow links.
func (s *JournalStore) removeInactive() error {
	p := s.logPath(1 - s.manifest.Slot)
	if e := checkPrivate(p, false); errors.Is(e, os.ErrNotExist) {
		return nil
	} else if e != nil {
		return e
	}
	if e := os.Remove(p); e != nil {
		return e
	}
	return s.syncDir()
}

// Compact discards only durably acknowledged ciphertext records. The new
// manifest authenticates the removed prefix's chain root and sequence. Live
// ciphertext is copied verbatim; no record is re-encrypted or renumbered.
// This is not secure erasure. With no external anchor rollback remains possible.
func (s *JournalStore) Compact() error {
	s.base.mu.Lock()
	defer s.base.mu.Unlock()
	return s.compactLocked()
}
func (s *JournalStore) compactLocked() error {
	if e := s.status(); e != nil {
		return e
	}
	v := s.manifest
	if v.Meta == nil || v.Meta.AckIn == v.Base {
		return nil
	}
	if v.Writes >= journalMaxWrites {
		return ErrExhausted
	}
	// Verify the full committed chain, including the prefix being removed.
	// Do not turn previously undetected corruption into a successful compaction.
	st, e := s.log.Stat()
	if e != nil {
		return s.poison(e)
	}
	if st.Size() != v.End {
		return s.poison(ErrCorrupt)
	}
	reader := io.NewSectionReader(s.log, 0, v.End)
	var root, cutRoot [32]byte
	if v.BaseRoot != nil {
		root = *v.BaseRoot
	}
	seq := v.Base
	var off, cut int64
	live := 0
	for off < v.End {
		var hdr [4]byte
		if _, e = io.ReadFull(reader, hdr[:]); e != nil {
			return s.poison(ErrCorrupt)
		}
		n := int64(binary.BigEndian.Uint32(hdr[:]))
		if n < int64(s.base.a.Overhead()) || n > int64(MaxPayload+s.base.a.Overhead()) || n > v.End-off-4 {
			return s.poison(ErrCorrupt)
		}
		r := make([]byte, 4+int(n))
		copy(r, hdr[:])
		if _, e = io.ReadFull(reader, r[4:]); e != nil {
			return s.poison(ErrCorrupt)
		}
		seq++
		data, e := s.base.a.Open(nil, nil, r[4:], journalAD(seq, root))
		if e != nil {
			return s.poison(ErrCorrupt)
		}
		root = journalRoot(root, r)
		off += int64(len(r))
		if seq <= v.Meta.AckIn {
			cut = off
			cutRoot = root
		} else {
			if live >= len(s.out) || s.out[live].Seq != seq || !bytes.Equal(data, s.out[live].Data) {
				clear(data)
				return s.poison(ErrCorrupt)
			}
			live++
		}
		clear(data)
	}
	if seq != v.High || root != v.Root || live != len(s.out) || cut == 0 {
		return s.poison(ErrCorrupt)
	}
	if e = s.removeInactive(); e != nil {
		return s.poison(e)
	}
	next := 1 - v.Slot
	if e = s.base.fault("compact-create"); e != nil {
		return s.poison(e)
	}
	f, e := createPrivateFile(s.logPath(next))
	if e != nil {
		return s.poison(e)
	}
	// On failure leave the candidate intact. The authenticated manifest selects
	// the only authoritative slot on reopen; never delete a possibly committed log.
	keep := false
	defer func() {
		if !keep {
			f.Close()
		}
	}()
	if e = s.base.fault("compact-copy"); e != nil {
		return s.poison(e)
	}
	n, e := io.Copy(f, io.NewSectionReader(s.log, cut, v.End-cut))
	if e != nil {
		return s.poison(e)
	}
	if n != v.End-cut {
		return s.poison(io.ErrShortWrite)
	}
	if e = f.Sync(); e != nil {
		return s.poison(e)
	}
	if e = s.base.fault("compact-synced"); e != nil {
		return s.poison(e)
	}
	// The new filename must be durable before the manifest may reference it.
	if e = s.syncDir(); e != nil {
		return s.poison(e)
	}
	if e = s.base.fault("compact-dir-synced"); e != nil {
		return s.poison(e)
	}
	v.Base = v.Meta.AckIn
	v.BaseRoot = &cutRoot
	v.Slot = next
	v.End -= cut
	if e = s.check(v, s.out); e != nil {
		return s.poison(e)
	}
	if e = s.commit(v); e != nil {
		return s.poison(e)
	}
	old := s.log
	s.log = f
	keep = true
	if e = old.Close(); e != nil {
		return s.poison(e)
	}
	if e = s.base.fault("compact-committed"); e != nil {
		return s.poison(e)
	}
	if e = s.removeInactive(); e != nil {
		return s.poison(e)
	}
	if e = s.base.fault("compact-cleaned"); e != nil {
		return s.poison(e)
	}
	return nil
}
