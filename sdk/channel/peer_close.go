package channel

import (
	"context"
	"encoding/binary"
	"math"
	"time"
)

// Live opt-in control extension, not a durable close marker or proof of effects.
// Both peers must enable it. Controls use the existing authenticated session.
type peerCloseState struct {
	started, peerKnown, complete                             bool
	localTarget, peerTarget                                  uint64
	peerIntentOn, intentSentOn, readySentOn, readyReceivedOn int
	lastControl                                              time.Time
	finalOn, finishSentOn, finishReceivedOn, receiptSentOn   int
	finishAttemptOn, receiptReceivedOn                       int
	finalResult                                              string
	finalDeadline                                            time.Time
}

func (c *Channel) startPeerCloseLocked() {
	if !c.peerClose.started {
		c.sendClosed = true
		c.peerClose.started = true
		c.peerClose.localTarget = c.nextSeq - 1
		c.cond.Broadcast()
	}
}

// PreparePeerCloseContext freezes both peers when intent is delivered and waits
// for both durable ACK barriers and peer readiness. Recv/Commit must continue.
// Timeout retains the freeze. It does not disconnect automatically.
func (c *Channel) PreparePeerCloseContext(ctx context.Context) error {
	if !c.cfg.PeerClose {
		return ErrBadConfig
	}
	stop := c.wakeOn(ctx)
	defer stop()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.errLocked(); err != nil {
		return err
	}
	c.startPeerCloseLocked()
	for {
		if err := c.errLocked(); err != nil {
			return err
		}
		if c.peerClose.complete {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		c.cond.Wait()
	}
}
func (c *Channel) localPeerReadyLocked() bool {
	p := &c.peerClose
	return p.started && p.peerKnown && c.ackIn >= p.localTarget && (c.cfg.Store == nil || c.ackInPersisted >= p.localTarget) && c.ackValueLocked() >= p.peerTarget
}
func (c *Channel) updatePeerCompleteLocked(a *sess) {
	p := &c.peerClose
	if a == c.active && !a.dead && c.localPeerReadyLocked() && p.readyReceivedOn == a.id && p.readySentOn == a.id {
		p.complete = true
		if c.cfg.AutoClose && c.initiator && p.finalOn == 0 && !c.replacing {
			c.pinFinalLocked(a)
		}
		c.cond.Broadcast()
	}
}
func (c *Channel) handlePeerCloseLocked(a *sess, f frame) error {
	if !c.cfg.PeerClose {
		return c.violationLocked("peer shutdown extension disabled")
	}
	if a == nil || a != c.active || a.dead {
		return nil
	}
	p := &c.peerClose
	if f.n == math.MaxUint64 {
		return c.violationLocked("invalid peer shutdown boundary")
	}
	switch f.typ {
	case typeCloseIntent:
		if p.peerKnown && p.peerTarget != f.n {
			return c.violationLocked("peer shutdown boundary changed")
		}
		if f.n < c.rcvNext-1 || f.n-c.consumed > uint64(c.cfg.WindowMsgs) {
			return c.violationLocked("peer shutdown boundary outside receive window")
		}
		for seq := range c.reorder {
			if seq > f.n {
				return c.violationLocked("peer shutdown boundary below buffered data")
			}
		}
		c.startPeerCloseLocked()
		p.peerKnown, p.peerTarget, p.peerIntentOn = true, f.n, a.id
	case typeCloseReady:
		if !p.started || !p.peerKnown || p.peerIntentOn != a.id || p.peerTarget != f.n || binary.BigEndian.Uint64(f.payload) != p.localTarget {
			return c.violationLocked("peer shutdown READY without matching INTENT and targets")
		}
		p.readyReceivedOn = a.id
		c.updatePeerCompleteLocked(a)
	case typeCloseFinish, typeCloseReceipt:
		return c.handleFinalLocked(a, f)
	}
	return nil
}
func (c *Channel) peerControlLocked(a *sess) []byte {
	p := &c.peerClose
	if !c.cfg.PeerClose || !p.started {
		return nil
	}
	if p.finalResult != "" {
		return nil
	}
	if p.intentSentOn != a.id {
		return encode(typeCloseIntent, c.cfg.ID, p.localTarget, nil)
	}
	if f := c.finalControlLocked(a); f != nil {
		return f
	}
	if p.peerIntentOn == a.id && c.localPeerReadyLocked() && (p.readySentOn != a.id || (p.finalOn == 0 && time.Since(p.lastControl) >= time.Second)) {
		var body [8]byte
		binary.BigEndian.PutUint64(body[:], p.peerTarget)
		return encode(typeCloseReady, c.cfg.ID, p.localTarget, body[:])
	}
	return nil
}
func (c *Channel) peerControlSentLocked(a *sess, raw []byte) {
	if a != c.active || a.dead {
		return
	}
	p := &c.peerClose
	p.lastControl = time.Now()
	if raw[1] == typeCloseIntent {
		p.intentSentOn = a.id
	} else if raw[1] == typeCloseReady {
		p.readySentOn = a.id
		c.updatePeerCompleteLocked(a)
	} else {
		c.finalControlSentLocked(a, raw[1])
	}
}
