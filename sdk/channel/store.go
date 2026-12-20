package channel

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// Meta is the durable channel state.
type Meta struct {
	Binding   [32]byte
	Version   uint32 // durable schema; legacy unversioned channel metadata is refused
	MaxTx     uint64 // highest individually reserved transmission attempt
	ID        ChannelID
	Inc       Incarnation
	Initiator bool
	Ordinal   uint64 // initiator: last session ordinal used; responder: last accepted
	AckIn     uint64 // peer has ACKed our messages through this sequence
	Committed uint64 // we have committed the peer's messages through this sequence
}

// StoredMsg is one outbound message awaiting a peer ACK.
type StoredMsg struct {
	Seq  uint64
	Data []byte
}

// Store makes a channel endpoint durable across process crashes.
// Implementations must make SaveMeta atomic and Append durable before returning.
type Store interface {
	Load() (*Meta, []StoredMsg, error) // (nil, nil, nil) when empty
	SaveMeta(Meta) error
	Append(StoredMsg) error
	Truncate(ackedThrough uint64) error // may reclaim space lazily
}

// FileStore is a laboratory-only plaintext durable Store: meta.json (write-temp, fsync, rename,
// fsync directory) and an append-only out.log of CRC-protected records.
// A durable append watermark is saved before Append returns. Only bytes beyond
// that watermark may be discarded. Legacy metadata without the watermark is refused.
type FileStore struct {
	dir    string
	NoSync bool // testing only: skip fsync

	mu     sync.Mutex
	f      *os.File
	live   []recRef
	size   int64
	deadB  int64
	acked  uint64
	high   uint64
	meta   *Meta
	failed error
}

var ErrCorrupt = errors.New("channel: durable store corrupt")

type fileMeta struct {
	Meta     Meta
	Appended uint64
}
type fileEnvelope struct {
	State json.RawMessage
	Sum   string
}

type recRef struct {
	seq      uint64
	off, len int64
}

const recHdr = 8 + 4 + 4 // seq, length, crc32

// OpenFileStore opens (creating if needed) a FileStore in dir (mode 0700).
func OpenFileStore(dir string) (*FileStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &FileStore{dir: dir}, nil
}

func (s *FileStore) sync(f *os.File) error {
	if s.NoSync {
		return nil
	}
	return f.Sync()
}

func (s *FileStore) syncDir() error {
	if s.NoSync {
		return nil
	}
	d, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *FileStore) Load() (*Meta, []StoredMsg, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed != nil {
		return nil, nil, s.failed
	}
	if s.f != nil {
		return nil, nil, errors.New("channel: FileStore already loaded")
	}
	var meta *Meta
	var high, ack uint64
	path := filepath.Join(s.dir, "out.log")
	if b, err := os.ReadFile(filepath.Join(s.dir, "meta.json")); err == nil {
		var env fileEnvelope
		if json.Unmarshal(b, &env) != nil || len(env.State) == 0 {
			return nil, nil, fmt.Errorf("%w: legacy or malformed metadata", ErrCorrupt)
		}
		sum := sha256.Sum256(env.State)
		if env.Sum != hex.EncodeToString(sum[:]) {
			return nil, nil, fmt.Errorf("%w: metadata checksum", ErrCorrupt)
		}
		var st fileMeta
		if json.Unmarshal(env.State, &st) != nil || st.Appended < st.Meta.AckIn {
			return nil, nil, fmt.Errorf("%w: metadata watermark", ErrCorrupt)
		}
		meta = &st.Meta
		high = st.Appended
		ack = meta.AckIn
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	if meta == nil {
		if info, err := os.Stat(path); err == nil && info.Size() != 0 {
			return nil, nil, fmt.Errorf("%w: log without metadata", ErrCorrupt)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, nil, err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	var out []StoredMsg
	var live []recRef
	var off, dead int64
	var last uint64
	r := bufio.NewReader(f)
	for {
		if high == ack || last == high {
			break
		}
		var h [recHdr]byte
		_, err := io.ReadFull(r, h[:])
		if err != nil {
			return nil, nil, fmt.Errorf("%w: accepted record header: %v", ErrCorrupt, err)
		}
		seq := binary.BigEndian.Uint64(h[:8])
		n := binary.BigEndian.Uint32(h[8:12])
		sum := binary.BigEndian.Uint32(h[12:16])
		if n > MaxPayload || seq == 0 || seq > high || (last == 0 && seq > ack+1) || (last != 0 && seq != last+1) {
			return nil, nil, fmt.Errorf("%w: record sequence or length", ErrCorrupt)
		}
		data := make([]byte, n)
		if _, err = io.ReadFull(r, data); err != nil {
			return nil, nil, fmt.Errorf("%w: accepted record body", ErrCorrupt)
		}
		if crc32.ChecksumIEEE(append(h[:12:12], data...)) != sum {
			return nil, nil, fmt.Errorf("%w: record checksum", ErrCorrupt)
		}
		if seq > ack {
			out = append(out, StoredMsg{seq, data})
			live = append(live, recRef{seq, off, recHdr + int64(n)})
		} else {
			dead += recHdr + int64(n)
		}
		off += recHdr + int64(n)
		last = seq
	}
	if high > ack && last != high {
		return nil, nil, fmt.Errorf("%w: missing accepted records", ErrCorrupt)
	}
	// Discard only an unaccepted suffix, or an entirely acknowledged log.
	if err = f.Truncate(off); err != nil {
		return nil, nil, err
	}
	if err = s.sync(f); err != nil {
		return nil, nil, err
	}
	if _, err = f.Seek(off, io.SeekStart); err != nil {
		return nil, nil, err
	}
	s.f, s.size, s.deadB, s.live, s.acked, s.high, s.meta = f, off, dead, live, ack, high, meta
	ok = true
	return meta, out, nil
}

func (s *FileStore) saveLocked(m Meta, high uint64) error {
	state, err := json.Marshal(fileMeta{m, high})
	if err != nil {
		return err
	}
	sum := sha256.Sum256(state)
	b, err := json.Marshal(fileEnvelope{state, hex.EncodeToString(sum[:])})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".meta-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	n, err := f.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = s.sync(f)
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(s.dir, "meta.json")); err != nil {
		return err
	}
	if err = s.syncDir(); err != nil {
		return err
	}
	s.meta = &m
	s.high = high
	return nil
}
func (s *FileStore) SaveMeta(m Meta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed != nil {
		return s.failed
	}
	if s.f == nil {
		return errors.New("channel: FileStore not loaded")
	}
	if m.AckIn > s.high || (s.meta != nil && m.AckIn < s.meta.AckIn) {
		return fmt.Errorf("%w: ACK watermark", ErrCorrupt)
	}
	if err := s.saveLocked(m, s.high); err != nil {
		s.failed = err
		return err
	}
	return nil
}
func (s *FileStore) Append(m StoredMsg) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed != nil {
		return s.failed
	}
	if s.f == nil || s.meta == nil {
		return errors.New("channel: FileStore metadata not loaded")
	}
	if m.Seq == 0 || m.Seq != s.high+1 || len(m.Data) > MaxPayload {
		return fmt.Errorf("%w: append sequence or length", ErrCorrupt)
	}
	rec := make([]byte, recHdr+len(m.Data))
	binary.BigEndian.PutUint64(rec[:8], m.Seq)
	binary.BigEndian.PutUint32(rec[8:12], uint32(len(m.Data)))
	copy(rec[recHdr:], m.Data)
	binary.BigEndian.PutUint32(rec[12:16], crc32.ChecksumIEEE(append(rec[:12:12], m.Data...)))
	n, err := s.f.Write(rec)
	if err == nil && n != len(rec) {
		err = io.ErrShortWrite
	}
	if err == nil {
		err = s.sync(s.f)
	}
	if err == nil {
		err = s.saveLocked(*s.meta, m.Seq)
	}
	if err != nil {
		s.failed = err
		return err
	}
	s.live = append(s.live, recRef{m.Seq, s.size, int64(len(rec))})
	s.size += int64(len(rec))
	return nil
}

// Truncate forgets ACKed records and compacts out.log when at least half of it
// (and at least 1 MiB) is dead.
func (s *FileStore) Truncate(acked uint64) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed != nil {
		return s.failed
	}
	if s.meta == nil || acked > s.meta.AckIn {
		return fmt.Errorf("%w: unpersisted ACK", ErrCorrupt)
	}
	defer func() {
		if err != nil {
			s.failed = err
		}
	}()
	if acked <= s.acked || s.f == nil {
		return nil
	}
	s.acked = acked
	i := 0
	for i < len(s.live) && s.live[i].seq <= acked {
		s.deadB += s.live[i].len
		i++
	}
	s.live = append([]recRef(nil), s.live[i:]...)
	if s.deadB < 1<<20 || s.deadB*2 < s.size {
		return nil
	}
	tmpPath := filepath.Join(s.dir, "out.log.tmp")
	tmp, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	var off int64
	var nl []recRef
	for _, r := range s.live {
		buf := make([]byte, r.len)
		if _, err := s.f.ReadAt(buf, r.off); err != nil {
			tmp.Close()
			return err
		}
		if _, err := tmp.Write(buf); err != nil {
			tmp.Close()
			return err
		}
		nl = append(nl, recRef{r.seq, off, r.len})
		off += r.len
	}
	if err := s.sync(tmp); err != nil {
		tmp.Close()
		return err
	}
	tmp.Close()
	if err := os.Rename(tmpPath, filepath.Join(s.dir, "out.log")); err != nil {
		return err
	}
	if err := s.syncDir(); err != nil {
		return err
	}
	s.f.Close()
	f, err := os.OpenFile(filepath.Join(s.dir, "out.log"), os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		f.Close()
		return err
	}
	s.f, s.live, s.size, s.deadB = f, nl, off, 0
	return nil
}

// Close releases the log file.
func (s *FileStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}
