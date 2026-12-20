package channel

import (
	"context"
	"encoding/binary"
	"errors"
	"time"
)

// A final receipt confirms that the authenticated responder received the
// initiator's FINISH and met its local durable barriers. It does not establish
// common knowledge, prove application effects, or create a durable tombstone.
const (
	FinalReceiptConfirmed = "receipt_confirmed"
	FinalResponderLocal   = "responder_local_peer_receipt_unknown"
	FinalUncertain        = "uncertain"
)

var ErrCloseUncertain = errors.New("channel: automatic close uncertain; durable state retained")

func (c *Channel) finalCloseBudget() time.Duration { return 4*c.cfg.AckWait + 5*time.Second }
func (c *Channel) pinFinalLocked(a *sess) {
	p := &c.peerClose
	if p.finalOn == 0 {
		p.finalOn = a.id
		p.finalDeadline = time.Now().Add(c.finalCloseBudget())
		c.cond.Broadcast()
	}
}
func (c *Channel) setFinalLocked(result string) {
	if c.peerClose.finalResult == "" {
		c.peerClose.finalResult = result
		c.cond.Broadcast()
	}
}
func (c *Channel) handleFinalLocked(a *sess, f frame) error {
	p := &c.peerClose
	if !c.cfg.AutoClose || !c.localPeerReadyLocked() || p.peerIntentOn != a.id || p.readyReceivedOn != a.id || f.n != p.peerTarget || binary.BigEndian.Uint64(f.payload) != p.localTarget {
		return c.violationLocked("invalid automatic close control")
	}
	switch f.typ {
	case typeCloseFinish:
		if c.initiator || (p.finalOn != 0 && p.finalOn != a.id) {
			return c.violationLocked("unexpected FINISH")
		}
		c.pinFinalLocked(a)
		p.finishReceivedOn = a.id
	case typeCloseReceipt:
		if !c.initiator || p.finalOn != a.id || p.finishAttemptOn != a.id {
			return c.violationLocked("unexpected final receipt")
		}
		p.receiptReceivedOn = a.id
		if p.finishSentOn == a.id {
			c.setFinalLocked(FinalReceiptConfirmed)
		}
	}
	return nil
}
func (c *Channel) finalControlLocked(a *sess) []byte {
	p := &c.peerClose
	if !c.cfg.AutoClose || !p.complete {
		return nil
	}
	// Completion may have occurred while a replacement was being established.
	if c.initiator && p.finalOn == 0 && !c.replacing {
		c.pinFinalLocked(a)
	}
	if p.finalOn != a.id {
		return nil
	}
	var typ byte
	if c.initiator && p.finishSentOn != a.id {
		typ = typeCloseFinish
		p.finishAttemptOn = a.id
	}
	if !c.initiator && p.finishReceivedOn == a.id && p.receiptSentOn != a.id {
		typ = typeCloseReceipt
	}
	if typ == 0 {
		return nil
	}
	var body [8]byte
	binary.BigEndian.PutUint64(body[:], p.peerTarget)
	return encode(typ, c.cfg.ID, p.localTarget, body[:])
}
func (c *Channel) finalControlSentLocked(a *sess, typ byte) {
	p := &c.peerClose
	if p.finalOn != a.id {
		return
	}
	if typ == typeCloseFinish {
		p.finishSentOn = a.id
		if p.receiptReceivedOn == a.id {
			c.setFinalLocked(FinalReceiptConfirmed)
		}
	} else if typ == typeCloseReceipt {
		p.receiptSentOn = a.id
	}
}
func (c *Channel) finalSessionEndedLocked(a *sess) {
	p := &c.peerClose
	if p.finalOn != a.id {
		return
	}
	if !c.initiator && p.finishReceivedOn == a.id && p.receiptSentOn == a.id {
		// Even a clean transport EOF cannot prove remote receipt. This outcome is
		// deliberately distinct from initiator receipt confirmation.
		c.setFinalLocked(FinalResponderLocal)
	} else {
		c.setFinalLocked(FinalUncertain)
	}
}
func (c *Channel) finalCloseLoop() {
	defer c.wg.Done()
	c.mu.Lock()
	for !c.closed && c.peerClose.finalResult == "" {
		p := &c.peerClose
		if p.finalOn != 0 && time.Now().After(p.finalDeadline) {
			c.setFinalLocked(FinalUncertain)
			break
		}
		c.waitFor(100 * time.Millisecond)
	}
	result, closed := c.peerClose.finalResult, c.closed
	c.mu.Unlock()
	if closed {
		return
	}
	if result == FinalUncertain {
		c.shutdown(ErrCloseUncertain)
	} else {
		c.shutdown(nil)
	}
}

// FinalisePeerCloseContext initiates automatic closure and waits for all channel
// workers and sessions to exit. The responder may return nil after local
// completion without evidence that the initiator received its receipt; consult
// Stats.PeerFinalResult. Timeout does not delete or acknowledge any data.
func (c *Channel) FinalisePeerCloseContext(ctx context.Context) error {
	if !c.cfg.AutoClose {
		return ErrBadConfig
	}
	c.mu.Lock()
	if !c.closed {
		c.startPeerCloseLocked()
	}
	c.mu.Unlock()
	return c.WaitPeerFinalContext(ctx)
}

// WaitPeerFinalContext waits for automatic finalisation or terminal failure,
// without initiating a close. It can be used while receiving and committing.
func (c *Channel) WaitPeerFinalContext(ctx context.Context) error {
	if !c.cfg.AutoClose {
		return ErrBadConfig
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.stopped:
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fatal != nil {
		return c.fatal
	}
	switch c.peerClose.finalResult {
	case FinalReceiptConfirmed, FinalResponderLocal:
		return nil
	default:
		return ErrCloseUncertain
	}
}
