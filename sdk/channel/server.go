package channel

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ServerConfig bounds a responder.
type ServerConfig struct {
	Channel      Config        // template for responder channels (ID and Dial ignored)
	MaxChannels  int           // live channels (1,024)
	HelloTimeout time.Duration // HELLO must arrive within this after the FK-1 session is up (10 s)
	ClosedMemory int           // recently ended channel IDs refused for re-attachment (4,096)
	// StoreFor returns the durable Store of channel id (nil = in-memory channels).
	StoreFor func(id ChannelID) (Store, error)
}

var (
	ErrAdmission = errors.New("channel: admission refused")
	ErrStale     = errors.New("channel: stale or replayed session attachment")
	ErrHello     = errors.New("channel: missing or malformed HELLO")
)

// Server routes FK-1 sessions to responder channels by their HELLO frame.
// One Server must serve ONE pinned peer identity: every session it is given is
// already authenticated to that peer by FK-1; the channel layer only routes.
type Server struct {
	cfg      ServerConfig
	attachMu sync.Mutex
	mu       sync.Mutex
	chans    map[ChannelID]*Channel
	closed   map[ChannelID]struct{}
	order    []ChannelID
	newCh    chan *Channel
	done     chan struct{}
	stopped  bool
	stopOnce sync.Once
	st       ServerStats
}

// ServerStats counts attachment outcomes.
type ServerStats struct {
	Attached, NewChannels, Restored                               uint64
	RefusedHello, RefusedStale, RefusedIdentity, RefusedAdmission uint64
}

func NewServer(cfg ServerConfig) *Server {
	if cfg.MaxChannels == 0 {
		cfg.MaxChannels = 1024
	}
	if cfg.HelloTimeout == 0 {
		cfg.HelloTimeout = 10 * time.Second
	}
	if cfg.ClosedMemory == 0 {
		cfg.ClosedMemory = 4096
	}
	return &Server{cfg: cfg, chans: map[ChannelID]*Channel{}, closed: map[ChannelID]struct{}{},
		newCh: make(chan *Channel, cfg.MaxChannels), done: make(chan struct{})}
}

func (s *Server) Stats() ServerStats { s.mu.Lock(); defer s.mu.Unlock(); return s.st }

// Accept returns each channel once, when first contacted (or restored).
func (s *Server) Accept() *Channel { c, _ := s.AcceptContext(context.Background()); return c }

// AcceptContext waits for a new channel or cancellation.
func (s *Server) AcceptContext(ctx context.Context) (*Channel, error) {
	select {
	case c := <-s.newCh:
		s.mu.Lock()
		stopped := s.stopped
		s.mu.Unlock()
		if stopped {
			return nil, ErrClosed
		}
		return c, nil
	case <-s.done:
		return nil, ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Server) count(p *uint64) { s.mu.Lock(); *p++; s.mu.Unlock() }

// Attach reads the session's HELLO (bounded by HelloTimeout) and hands the
// session to its channel. Rules:
//   - unknown channel ID: create (or restore from its Store) unless at capacity
//     or recently ended;
//   - known ID with a different incarnation: refuse (collision / stale state);
//   - ordinal not strictly greater than the last accepted: refuse (stale or replayed);
//   - otherwise the session becomes the channel's active session (at most two kept).
func (s *Server) Attach(se Session) error {
	t := time.AfterFunc(s.cfg.HelloTimeout, func() { se.Close() })
	b, err := se.Recv()
	t.Stop()
	if err != nil {
		se.Close()
		s.count(&s.st.RefusedHello)
		return fmt.Errorf("%w: %v", ErrHello, err)
	}
	f, err := decode(b)
	if err != nil || f.typ != typeHello {
		se.Close()
		s.count(&s.st.RefusedHello)
		return ErrHello
	}
	s.attachMu.Lock()
	defer s.attachMu.Unlock()
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		se.Close()
		return ErrClosed
	}
	ch := s.chans[f.ch]
	if ch == nil {
		if _, gone := s.closed[f.ch]; gone {
			s.st.RefusedStale++
			s.mu.Unlock()
			se.Close()
			return ErrStale
		}
		if len(s.chans) >= s.cfg.MaxChannels {
			s.st.RefusedAdmission++
			s.mu.Unlock()
			se.Close()
			return ErrAdmission
		}
		ch, err = s.openLocked(f)
		if err != nil {
			if errors.Is(err, ErrIdentity) {
				s.st.RefusedIdentity++
			} else if errors.Is(err, ErrStale) {
				s.st.RefusedStale++
			}
			s.mu.Unlock()
			se.Close()
			return err
		}
	} else {
		ch.mu.Lock()
		switch {
		case ch.closed || ch.peerClose.finalOn != 0:
			err = ErrClosed
		case ch.inc != f.inc:
			err = ErrIdentity
			s.st.RefusedIdentity++
		case f.n <= ch.ordinal:
			err = ErrStale
			s.st.RefusedStale++
		default:
			ch.ordinal = f.n
			ch.metaDirty = true
		}
		ch.mu.Unlock()
		if err != nil {
			s.mu.Unlock()
			se.Close()
			return err
		}
	}
	if ch.cfg.Store != nil {
		if _, err := ch.persistMeta(); err != nil {
			s.mu.Unlock()
			se.Close()
			ch.shutdown(err)
			return err
		}
	}
	s.st.Attached++
	s.mu.Unlock()
	if _, ok := ch.addSession(se); !ok {
		return ErrClosed
	}
	return nil
}

func (s *Server) openLocked(f frame) (*Channel, error) {
	cfg := s.cfg.Channel
	cfg.ID, cfg.Dial, cfg.DialContext = f.ch, nil, nil
	if s.cfg.StoreFor != nil {
		st, err := s.cfg.StoreFor(f.ch)
		if err != nil {
			return nil, err
		}
		cfg.Store = st
	}
	ch, err := newChannel(cfg, false)
	if err != nil {
		return nil, err
	}
	restored := ch.ordinal > 0
	if restored {
		if ch.inc != f.inc {
			return nil, ErrIdentity
		}
		if f.n <= ch.ordinal {
			return nil, ErrStale
		}
	} else {
		ch.inc = f.inc
	}
	ch.ordinal = f.n
	if cfg.Store != nil {
		if _, err := ch.persistMeta(); err != nil {
			return nil, err
		}
	}
	ch.onEnd = s.ended // set before the channel becomes visible to the application
	// Attach serialises producers; only Accept can remove from this queue.
	// Start and register before publication so a caller cannot race a zero
	// worker-count Wait with start().
	if len(s.newCh) == cap(s.newCh) {
		return nil, ErrAdmission
	}
	s.chans[f.ch] = ch
	ch.start()
	s.newCh <- ch
	if restored {
		s.st.Restored++
	}
	s.st.NewChannels++
	return ch, nil
}

// ended removes a finished channel and remembers its ID (bounded) so that a
// stale or replayed attachment cannot resurrect it.
func (s *Server) ended(ch *Channel) {
	// Also fence any in-flight Attach metadata write before releasing the ID.
	s.attachMu.Lock()
	defer s.attachMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.chans[ch.cfg.ID] != ch {
		return
	}
	delete(s.chans, ch.cfg.ID)
	if ch.cfg.Store != nil {
		return // durable channels may legitimately resume after a crash
	}
	s.closed[ch.cfg.ID] = struct{}{}
	s.order = append(s.order, ch.cfg.ID)
	for len(s.order) > s.cfg.ClosedMemory {
		delete(s.closed, s.order[0])
		s.order = s.order[1:]
	}
}

// Close refuses further attachments, wakes Accept and aborts all admitted channels.
// The caller still owns the listener and any pending handshakes and stores.
func (s *Server) Close() {
	s.stopOnce.Do(func() {
		s.attachMu.Lock()
		s.mu.Lock()
		s.stopped = true
		close(s.done)
		channels := make([]*Channel, 0, len(s.chans))
		for _, c := range s.chans {
			channels = append(channels, c)
		}
		s.mu.Unlock()
		s.attachMu.Unlock()
		for _, c := range channels {
			c.Abort()
		}
	})
}
