package channel

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand"
	"testing"
	"time"
)

func TestPeerCloseOneSidedIntent(t *testing.T) {
	w := &fakeWorld{rng: rand.New(rand.NewSource(17)), cap: 1000}
	cfg := testConfig(1000)
	cfg.PeerClose = true
	w.srv = NewServer(ServerConfig{Channel: cfg})
	defer w.srv.Close()
	cfg.ID = NewChannelID()
	cfg.Dial = w.dial
	a, e := Dial(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Abort()
	b := w.srv.Accept()
	if b == nil {
		t.Fatal("accept")
	}
	defer b.Abort()
	if e = a.Send([]byte("a")); e != nil {
		t.Fatal(e)
	}
	if e = b.Send([]byte("b")); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.PreparePeerCloseContext(ctx) }()
	for !b.Stats().PeerCloseStarted {
		select {
		case <-ctx.Done():
			t.Fatal("peer did not freeze")
		case <-time.After(time.Millisecond):
		}
	}
	if e = b.Send([]byte("late")); !errors.Is(e, ErrClosed) {
		t.Fatal("peer accepted send", e)
	}
	select {
	case e = <-done:
		t.Fatal("early readiness", e)
	default:
	}
	for _, x := range []*Channel{a, b} {
		if _, e = x.RecvContext(ctx); e != nil {
			t.Fatal(e)
		}
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if e = b.PreparePeerCloseContext(ctx); e != nil {
		t.Fatal(e)
	}
	if !a.Stats().PeerClosePrepared || !b.Stats().PeerClosePrepared {
		t.Fatal("missing preparation")
	}
	if e = a.Close(); e != nil {
		t.Fatal(e)
	}
	if e = b.Close(); e != nil {
		t.Fatal(e)
	}
}
func TestPeerCloseRejectsMalformedOrChangedBoundary(t *testing.T) {
	cfg := testConfig(20)
	cfg.PeerClose = true
	c, e := newChannel(cfg, false)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Abort()
	a := &sess{id: 1, s: closeOnlySession{}}
	c.active = a
	if e = c.handleLocked(a, encode(typeCloseReady, cfg.ID, 0, make([]byte, 8))); !errors.Is(e, ErrViolation) {
		t.Fatal(e)
	}
	if e = c.handleLocked(a, encode(typeCloseIntent, cfg.ID, 2, nil)); e != nil {
		t.Fatal(e)
	}
	if e = c.handleLocked(a, encode(typeCloseIntent, cfg.ID, 3, nil)); !errors.Is(e, ErrViolation) {
		t.Fatal(e)
	}
	if e = c.handleLocked(a, encode(typeData, cfg.ID, 3, []byte("late"))); !errors.Is(e, ErrViolation) {
		t.Fatal(e)
	}
	var body [8]byte
	binary.BigEndian.PutUint64(body[:], 7)
	if e = c.handleLocked(a, encode(typeCloseReady, cfg.ID, 2, body[:])); !errors.Is(e, ErrViolation) {
		t.Fatal(e)
	}
}
func TestPeerCloseLegacyDisabled(t *testing.T) {
	c, e := newChannel(testConfig(20), false)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Abort()
	if e = c.PreparePeerCloseContext(t.Context()); !errors.Is(e, ErrBadConfig) {
		t.Fatal(e)
	}
	if e = c.handleLocked(nil, encode(typeCloseIntent, c.cfg.ID, 0, nil)); !errors.Is(e, ErrViolation) {
		t.Fatal(e)
	}
}

func TestPeerCloseDurableAndSessionBound(t *testing.T) {
	cfg := testConfig(20)
	cfg.PeerClose = true
	cfg.Store = &barrierStore{}
	c, e := newChannel(cfg, false)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Abort()
	a := &sess{id: 1, s: closeOnlySession{}}
	b := &sess{id: 2, s: closeOnlySession{}}
	c.active = a
	c.nextSeq = 2
	c.ackIn = 1
	c.rcvNext = 2
	c.consumed = 1
	if e = c.handleLocked(a, encode(typeCloseIntent, cfg.ID, 1, nil)); e != nil {
		t.Fatal(e)
	}
	p := &c.peerClose
	if c.localPeerReadyLocked() {
		t.Fatal("unpersisted barriers treated as durable")
	}
	c.ackInPersisted = 1
	if c.localPeerReadyLocked() {
		t.Fatal("unpersisted receive checkpoint accepted")
	}
	c.ackPersisted = 1
	if !c.localPeerReadyLocked() {
		t.Fatal("persisted barriers rejected")
	}
	c.peerControlSentLocked(a, encode(typeCloseIntent, cfg.ID, 1, nil))
	var body [8]byte
	binary.BigEndian.PutUint64(body[:], 1)
	ready := encode(typeCloseReady, cfg.ID, 1, body[:])
	c.peerControlSentLocked(a, ready)
	c.active = b
	if e = c.handleLocked(a, ready); e != nil {
		t.Fatal(e)
	}
	if p.complete {
		t.Fatal("stale session readiness accepted")
	}
	if e = c.handleLocked(b, encode(typeCloseIntent, cfg.ID, 1, nil)); e != nil {
		t.Fatal(e)
	}
	if e = c.handleLocked(b, ready); e != nil {
		t.Fatal(e)
	}
	if p.complete {
		t.Fatal("local ready not sent on new session")
	}
	c.peerControlSentLocked(b, encode(typeCloseIntent, cfg.ID, 1, nil))
	c.peerControlSentLocked(b, ready)
	if !p.complete {
		t.Fatal("valid new-session readiness rejected")
	}
}
