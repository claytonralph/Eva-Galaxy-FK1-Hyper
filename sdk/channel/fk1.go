package channel

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/umbra-novus-labs/eva-galaxy/evagalaxy"
	"github.com/umbra-novus-labs/eva-galaxy/fk1"
)

// FK1Endpoint is one side's FK-1 v0.3 identity material, peer pins and limits.
// Every session gets its OWN eva-signerd process, closed with the session and
// never restarted. (The stock evagalaxy.Listener would share ONE signer, and so
// one 4,096 capacity and one register, across all accepted sessions.)
type FK1Endpoint struct {
	SignerExecutable string
	KeyPath, Unlock  string // key isolation from the application is a deployment matter (PO-IV1)
	AuditDir         string
	PublicEd         ed25519.PublicKey
	PublicPQ         []byte
	PeerEd           ed25519.PublicKey
	PeerPQ           []byte
	Profile          Profile
	SignerBudget     time.Duration // per signer call (3 s)

	// Admission (server side) and deadlines (both sides).
	HandshakeTimeout time.Duration // TCP connect + TLS + FK-1 setup (15 s)
	MaxHandshakes    int           // concurrent unauthenticated handshakes (16)
	HandshakeRate    float64       // new handshakes per second, burst = MaxHandshakes (20)
	MaxSessions      int           // live FK-1 sessions served (256)

	live     atomic.Int64
	reserved atomic.Int64
	hsMu     sync.Mutex
	tokens   float64
	last     time.Time
	stats    AdmissionStats
}

// AdmissionStats counts server-side admission decisions.
type AdmissionStats struct {
	Accepted, RefusedRate, RefusedConcurrency, RefusedSessions, HandshakeFailed atomic.Uint64
}

var ErrSessionLimit = errors.New("channel: FK-1 session limit reached")

func (e *FK1Endpoint) defaults() {
	if e.SignerBudget == 0 {
		e.SignerBudget = 3 * time.Second
	}
	if e.HandshakeTimeout == 0 {
		e.HandshakeTimeout = 15 * time.Second
	}
	if e.MaxHandshakes == 0 {
		e.MaxHandshakes = 16
	}
	if e.HandshakeRate == 0 {
		e.HandshakeRate = 20
	}
	if e.MaxSessions == 0 {
		e.MaxSessions = 256
	}
}

// reserve holds a process slot from before spawn through signer shutdown.
func (e *FK1Endpoint) reserve() bool {
	for {
		n := e.reserved.Load()
		if n >= int64(e.MaxSessions) {
			return false
		}
		if e.reserved.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

type fk1Session struct {
	c      *evagalaxy.Conn
	signer *evagalaxy.LockSignerClient
	once   sync.Once
	onEnd  func()
}

func (s *fk1Session) Send(b []byte) error { return s.c.Send(b) }
func (s *fk1Session) Recv() ([]byte, error) {
	m, err := s.c.Recv()
	return m.Data, err
}
func (s *fk1Session) Rekey() error            { return s.c.Rekey() }
func (s *fk1Session) ConfirmedEpochs() uint64 { return s.c.Stats().ConfirmedEpochs }
func (s *fk1Session) Err() error              { return s.c.Err() }
func (s *fk1Session) Close() error {
	s.once.Do(func() {
		s.c.Close()
		s.signer.Close()
		if s.onEnd != nil {
			s.onEnd()
		}
	})
	return nil
}

func (e *FK1Endpoint) signer(role fk1.Role) (*evagalaxy.LockSignerClient, error) {
	sg, err := evagalaxy.StartProtectedSignerClient(e.SignerExecutable, e.KeyPath, e.Unlock, false, role, e.PublicEd, e.PublicPQ, e.SignerBudget, e.AuditDir)
	if err != nil {
		return nil, err
	}
	if err := sg.CheckReady(false); err != nil {
		sg.Close()
		return nil, err
	}
	return sg, nil
}

func (e *FK1Endpoint) config(sg *evagalaxy.LockSignerClient) evagalaxy.Config {
	return evagalaxy.Config{Peer: e.PeerEd, PeerPQ: e.PeerPQ, LockS: true, LockSigner: sg,
		TurnInterval: e.Profile.TurnInterval, MinTurnSpacing: e.Profile.MinTurnSpacing,
		ConfirmDelay: e.Profile.ConfirmDelay, MaxPendingBytes: e.Profile.MaxPendingBytes}
}

// Dialer returns a Config.Dial function: each call spawns a fresh client signer
// and performs a full FK-1 establishment within HandshakeTimeout.
func (e *FK1Endpoint) Dialer(network, addr string) func() (Session, error) {
	dial := e.DialerContext(network, addr)
	return func() (Session, error) { return dial(context.Background()) }
}

// DialerContext allows the channel to cancel TCP/TLS/FK-1 setup. Signer startup
// remains bounded by the existing signer budget; no signer fallback is used.
func (e *FK1Endpoint) DialerContext(network, addr string) func(context.Context) (Session, error) {
	e.defaults()
	return func(ctx context.Context) (Session, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !e.reserve() {
			return nil, ErrSessionLimit
		}
		success := false
		defer func() {
			if !success {
				e.reserved.Add(-1)
			}
		}()
		deadline := time.Now().Add(e.HandshakeTimeout)
		nc, err := (&net.Dialer{Deadline: deadline}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { nc.Close() })
		defer stop()
		sg, err := e.signer(fk1.Client)
		if err != nil {
			nc.Close()
			return nil, err
		}
		nc.SetDeadline(deadline)
		c, err := evagalaxy.Client(nc, e.config(sg))
		if err != nil {
			sg.Close()
			nc.Close()
			return nil, err
		}
		if !stop() || ctx.Err() != nil {
			c.Close()
			sg.Close()
			nc.Close()
			return nil, ctx.Err()
		}
		nc.SetDeadline(time.Time{})
		success = true
		e.live.Add(1)
		return &fk1Session{c: c, signer: sg, onEnd: func() { e.live.Add(-1); e.reserved.Add(-1) }}, nil
	}
}

func (e *FK1Endpoint) admitRate() bool {
	e.hsMu.Lock()
	defer e.hsMu.Unlock()
	now := time.Now()
	if e.last.IsZero() {
		e.tokens = float64(e.MaxHandshakes)
	} else {
		e.tokens = min(float64(e.MaxHandshakes), e.tokens+now.Sub(e.last).Seconds()*e.HandshakeRate)
	}
	e.last = now
	if e.tokens < 1 {
		return false
	}
	e.tokens--
	return true
}

// Serve accepts TCP connections and runs the FK-1 server side on each with a
// fresh server signer. Admission control happens BEFORE a signer is spawned:
// a rate limit, a cap on concurrent handshakes, and a cap on live sessions.
// Each admitted connection must finish TLS + FK-1 setup within
// HandshakeTimeout and send its HELLO within the Server's HelloTimeout.
func (e *FK1Endpoint) Serve(ln net.Listener, srv *Server) error {
	return e.serve(ln, srv, false)
}

// ServeManaged is the single-listener application lifecycle variant. Closing
// the listener cancels pending network handshakes, waits for workers and aborts
// admitted channels before returning. Do not share srv with other listeners.
func (e *FK1Endpoint) ServeManaged(ln net.Listener, srv *Server) error {
	return e.serve(ln, srv, true)
}

func (e *FK1Endpoint) serve(ln net.Listener, srv *Server, managed bool) error {
	e.defaults()
	var mu sync.Mutex
	var workers sync.WaitGroup
	pending := map[net.Conn]struct{}{}
	if managed {
		defer func() {
			mu.Lock()
			for nc := range pending {
				nc.Close()
			}
			mu.Unlock()
			workers.Wait()
			srv.Close()
		}()
	}
	sem := make(chan struct{}, e.MaxHandshakes)
	for {
		nc, err := ln.Accept()
		if err != nil {
			return err
		}
		if !e.admitRate() {
			e.stats.RefusedRate.Add(1)
			nc.Close()
			continue
		}
		if !e.reserve() {
			e.stats.RefusedSessions.Add(1)
			nc.Close()
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			e.reserved.Add(-1)
			e.stats.RefusedConcurrency.Add(1)
			nc.Close()
			continue
		}
		if managed {
			mu.Lock()
			pending[nc] = struct{}{}
			mu.Unlock()
			workers.Add(1)
		}
		go func() {
			if managed {
				defer func() { mu.Lock(); delete(pending, nc); mu.Unlock(); workers.Done() }()
			}
			success := false
			defer func() {
				if !success {
					e.reserved.Add(-1)
				}
			}()
			released := false
			release := func() {
				if !released {
					released = true
					<-sem
				}
			}
			defer release()
			nc.SetDeadline(time.Now().Add(e.HandshakeTimeout))
			sg, err := e.signer(fk1.Server)
			if err != nil {
				e.stats.HandshakeFailed.Add(1)
				nc.Close()
				return
			}
			c, err := evagalaxy.Server(nc, e.config(sg))
			if err != nil {
				e.stats.HandshakeFailed.Add(1)
				sg.Close()
				nc.Close()
				return
			}
			nc.SetDeadline(time.Time{})
			e.live.Add(1)
			e.stats.Accepted.Add(1)
			release() // authenticated: no longer counts as a pending handshake
			success = true
			srv.Attach(&fk1Session{c: c, signer: sg, onEnd: func() { e.live.Add(-1); e.reserved.Add(-1) }})
		}()
	}
}

// Admission returns the server-side admission counters.
func (e *FK1Endpoint) Admission() (accepted, rate, concurrency, sessions, failed uint64) {
	return e.stats.Accepted.Load(), e.stats.RefusedRate.Load(), e.stats.RefusedConcurrency.Load(), e.stats.RefusedSessions.Load(), e.stats.HandshakeFailed.Load()
}

// LiveSessions reports FK-1 sessions currently served.
func (e *FK1Endpoint) LiveSessions() int64 { return e.live.Load() }
