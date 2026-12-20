package channel

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand"
	"testing"
	"time"
)

func TestAutoCloseEndToEnd(t *testing.T) {
	for _, responderStarts := range []bool{false, true} {
		t.Run(map[bool]string{true: "responder", false: "initiator"}[responderStarts], func(t *testing.T) {
			w := &fakeWorld{rng: rand.New(rand.NewSource(22)), cap: 1000}
			cfg := testConfig(1000)
			cfg.PeerClose = true
			cfg.AutoClose = true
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
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if e = a.Send([]byte("a")); e != nil {
				t.Fatal(e)
			}
			if e = b.Send([]byte("b")); e != nil {
				t.Fatal(e)
			}
			starter := a
			if responderStarts {
				starter = b
			}
			done := make(chan error, 1)
			go func() { done <- starter.FinalisePeerCloseContext(ctx) }()
			for !a.Stats().PeerCloseStarted || !b.Stats().PeerCloseStarted {
				select {
				case <-ctx.Done():
					t.Fatal("no freeze")
				case <-time.After(time.Millisecond):
				}
			}
			select {
			case e = <-done:
				t.Fatal("early termination", e)
			default:
			}
			for _, x := range []*Channel{a, b} {
				if e = x.Send([]byte("late")); !errors.Is(e, ErrClosed) {
					t.Fatal(e)
				}
				if _, e = x.RecvContext(ctx); e != nil {
					t.Fatal(e)
				}
			}
			if e = <-done; e != nil {
				t.Fatal(e)
			}
			if e = a.WaitPeerFinalContext(ctx); e != nil {
				t.Fatal(e)
			}
			if e = b.WaitPeerFinalContext(ctx); e != nil {
				t.Fatal(e)
			}
			if a.Stats().PeerFinalResult != FinalReceiptConfirmed || b.Stats().PeerFinalResult != FinalResponderLocal {
				t.Fatal(a.Stats(), b.Stats())
			}
			if e = a.Close(); e != nil {
				t.Fatal(e)
			}
			if e = b.Close(); e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestAutoCloseRejectsUnsolicitedReceipt(t *testing.T) {
	cfg := testConfig(20)
	cfg.PeerClose = true
	cfg.AutoClose = true
	c, e := newChannel(cfg, true)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Abort()
	a := &sess{id: 1, s: closeOnlySession{}}
	c.active = a
	if e = c.handleLocked(a, encode(typeCloseReceipt, cfg.ID, 0, make([]byte, 8))); !errors.Is(e, ErrViolation) {
		t.Fatal(e)
	}
}
func TestAutoCloseSessionLossUncertain(t *testing.T) {
	cfg := testConfig(20)
	cfg.PeerClose = true
	cfg.AutoClose = true
	c, e := newChannel(cfg, true)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Abort()
	a := &sess{id: 1, s: closeOnlySession{}}
	c.active = a
	c.pinFinalLocked(a)
	c.markDeadLocked(a)
	if c.peerClose.finalResult != FinalUncertain {
		t.Fatal(c.peerClose)
	}
}
func TestAutoCloseReceiptBeforeSendReturns(t *testing.T) {
	cfg := testConfig(20)
	cfg.PeerClose = true
	cfg.AutoClose = true
	c, e := newChannel(cfg, true)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Abort()
	a := &sess{id: 1, s: closeOnlySession{}}
	c.active = a
	if e = c.handleLocked(a, encode(typeCloseIntent, cfg.ID, 0, nil)); e != nil {
		t.Fatal(e)
	}
	var body [8]byte
	binary.BigEndian.PutUint64(body[:], 0)
	c.peerControlSentLocked(a, encode(typeCloseIntent, cfg.ID, 0, nil))
	c.peerControlSentLocked(a, encode(typeCloseReady, cfg.ID, 0, body[:]))
	if e = c.handleLocked(a, encode(typeCloseReady, cfg.ID, 0, body[:])); e != nil {
		t.Fatal(e)
	}
	f := c.finalControlLocked(a)
	if len(f) == 0 || f[1] != typeCloseFinish {
		t.Fatal("missing FINISH")
	}
	if e = c.handleLocked(a, encode(typeCloseReceipt, cfg.ID, 0, body[:])); e != nil {
		t.Fatal(e)
	}
	if c.peerClose.finalResult != "" {
		t.Fatal("premature completion")
	}
	c.finalControlSentLocked(a, typeCloseFinish)
	if c.peerClose.finalResult != FinalReceiptConfirmed {
		t.Fatal(c.peerClose)
	}
}
func TestAutoCloseRequiresPeerClose(t *testing.T) {
	cfg := testConfig(20)
	cfg.AutoClose = true
	if !errors.Is(cfg.Validate(), ErrBadConfig) {
		t.Fatal("accepted")
	}
}
