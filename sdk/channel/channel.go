package channel

import (
	"context"
	"crypto/rand"
	"fmt"
	"math"
	"sync"
	"time"
)

// Message is one delivered application message.
type Message struct {
	Seq  uint64
	Data []byte
}

// Stats is a snapshot of channel counters.
type Stats struct {
	Sent, Acked, Received, Consumed     uint64 // own messages queued / ACKed by peer; peer messages in order / consumed
	Retransmitted, Duplicates           uint64
	Sessions, Replacements              uint64
	EstablishFailures                   uint64
	DrainOK, DrainFailed                uint64
	SessionsEnded                       uint64 // ended without a successful drain on this side
	Violations                          uint64
	Unacked, UnackedBytes               int
	Buffered, BufferedBytes             int // inbound held for the application (inbox + reorder)
	LiveSessions                        int
	ActiveConfirmedEpochs               uint64
	Ordinal                             uint64
	PeerCloseStarted, PeerClosePrepared bool
	// PeerFinalResult distinguishes receipt-confirmed initiator closure from
	// responder-local completion and uncertain termination.
	PeerFinalResult string
}

type sess struct {
	s        Session
	id       int
	born     time.Time
	dead     bool
	draining bool
	maxSeq   uint64
}

type uent struct {
	seq  uint64
	data []byte
	on   int // session last sent on; 0 = not yet sent
}

// Channel is one endpoint. Create the initiator with Dial; responders come from a Server.
type Channel struct {
	cfg       Config
	initiator bool
	onEnd     func(*Channel) // server bookkeeping

	mu        sync.Mutex
	metaMu    sync.Mutex // serialises durable metadata writes; snapshots are taken inside it
	closeMu   sync.Mutex // serialises Close calls; never held by channel workers
	closeDone bool       // guarded by closeMu
	closeErr  error      // guarded by closeMu
	cond      *sync.Cond
	inc       Incarnation
	ordinal   uint64
	sessions  map[int]*sess
	active    *sess
	nextID    int

	// outbound
	nextSeq        uint64
	U              []*uent
	uBytes         int
	maxTx          uint64
	ackIn          uint64
	ackInPersisted uint64
	metaDirty      bool

	// inbound
	rcvNext      uint64
	reorder      map[uint64][]byte
	reorderBytes int
	inbox        []Message
	inboxBytes   int
	handedBytes  int
	handedSizes  []int
	consumed     uint64 // consumed (auto) or committed (manual) through
	handedOut    uint64 // highest seq returned by Recv
	ackPersisted uint64
	ackDue       bool
	ackSent      uint64
	ackSentOn    int
	ackSentAt    time.Time

	peerClose      peerCloseState
	sendClosed     bool // reject new sends while graceful close drains; mu protects
	replacing      bool
	cooldown       time.Time
	closing        bool
	closed         bool
	fatal          error
	st             Stats
	stop           chan struct{}
	stopped        chan struct{} // session cleanup and all workers complete
	lifetime       context.Context
	cancelLifetime context.CancelFunc
	wg             sync.WaitGroup
}

func newChannel(cfg Config, initiator bool) (*Channel, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	c := &Channel{cfg: cfg.withDefaults(), initiator: initiator, sessions: map[int]*sess{},
		nextSeq: 1, rcvNext: 1, reorder: map[uint64][]byte{}, stop: make(chan struct{}), stopped: make(chan struct{})}
	c.cond = sync.NewCond(&c.mu)
	if st := c.cfg.Store; st != nil {
		meta, out, err := st.Load()
		if err != nil {
			return nil, err
		}
		if meta != nil {
			if meta.ID != cfg.ID || meta.Initiator != initiator || meta.Binding != cfg.Binding {
				return nil, ErrIdentity
			}
			if err := c.restore(*meta, out); err != nil {
				return nil, err
			}
		} else if len(out) != 0 {
			return nil, fmt.Errorf("%w: outbound records without metadata", ErrBadConfig)
		} else if initiator {
			rand.Read(c.inc[:])
			if err := st.SaveMeta(c.metaLocked()); err != nil {
				return nil, err
			}
		}
	} else if initiator {
		rand.Read(c.inc[:])
	}
	c.lifetime, c.cancelLifetime = context.WithCancel(context.Background())
	return c, nil
}

func (c *Channel) restore(m Meta, out []StoredMsg) error {
	if m.Version != 1 || m.AckIn > m.MaxTx || m.MaxTx == math.MaxUint64 || m.Committed == math.MaxUint64 {
		return fmt.Errorf("%w: unsupported or inconsistent durable metadata", ErrBadConfig)
	}
	c.inc, c.ordinal, c.ackIn = m.Inc, m.Ordinal, m.AckIn
	c.consumed, c.handedOut, c.ackPersisted = m.Committed, m.Committed, m.Committed
	c.rcvNext = m.Committed + 1
	c.nextSeq = m.AckIn + 1
	c.maxTx = m.MaxTx
	c.ackInPersisted = m.AckIn
	for _, o := range out {
		if o.Seq <= m.AckIn {
			continue
		}
		if o.Seq != c.nextSeq || o.Seq == math.MaxUint64 || len(o.Data) > MaxPayload || len(c.U) >= c.cfg.WindowMsgs || c.uBytes+len(o.Data) > c.cfg.WindowBytes {
			return fmt.Errorf("%w: inconsistent durable queue", ErrBadConfig)
		}
		c.U = append(c.U, &uent{seq: o.Seq, data: o.Data})
		c.uBytes += len(o.Data)
		c.nextSeq = o.Seq + 1
	}
	if c.maxTx >= c.nextSeq {
		return fmt.Errorf("%w: attempted boundary exceeds queue", ErrBadConfig)
	}
	return nil
}

func (c *Channel) metaLocked() Meta {
	return Meta{Binding: c.cfg.Binding, Version: 1, MaxTx: c.maxTx, ID: c.cfg.ID, Inc: c.inc, Initiator: c.initiator, Ordinal: c.ordinal, AckIn: c.ackIn, Committed: c.ackPersistedTarget()}
}

func (c *Channel) ackPersistedTarget() uint64 { return c.consumed }

// persistMeta writes a fresh snapshot; serialised so on-disk state never regresses.
func (c *Channel) persistMeta() (Meta, error) {
	c.metaMu.Lock()
	defer c.metaMu.Unlock()
	c.mu.Lock()
	m := c.metaLocked()
	c.metaDirty = false
	st := c.cfg.Store
	c.mu.Unlock()
	if st == nil {
		return m, nil
	}
	err := st.SaveMeta(m)
	if err == nil {
		err = st.Truncate(m.AckIn)
	}
	c.mu.Lock()
	if err != nil {
		c.metaDirty = true
	} else {
		c.ackInPersisted = max(c.ackInPersisted, m.AckIn)
		c.ackPersisted = max(c.ackPersisted, m.Committed)
		c.cond.Broadcast()
	}
	c.mu.Unlock()
	return m, err
}

func (c *Channel) start() {
	c.wg.Add(2)
	go c.senderLoop()
	go c.ticker()
	if c.cfg.AutoClose {
		c.wg.Add(1)
		go c.finalCloseLoop()
	}
	if c.initiator {
		c.wg.Add(1)
		go c.controller()
	}
}

// Dial opens (or, with a Store holding prior state, resumes) the initiator
// side of a channel and establishes its first session.
func Dial(cfg Config) (*Channel, error) { return DialContext(context.Background(), cfg) }

// DialContext cancels initial establishment; after return the channel owns its lifetime.
// Legacy Config.Dial callbacks remain supported but cannot be forcibly interrupted.
func DialContext(ctx context.Context, cfg Config) (*Channel, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cfg.Dial == nil && cfg.DialContext == nil {
		return nil, ErrNoDialer
	}
	c, err := newChannel(cfg, true)
	if err != nil {
		return nil, err
	}
	c.replacing = true
	c.start()
	stop := context.AfterFunc(ctx, c.cancelLifetime)
	err = c.establish()
	stop()
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		c.Abort()
		return nil, err
	}
	c.mu.Lock()
	c.replacing = false
	c.mu.Unlock()
	return c, nil
}

func (c *Channel) wakeOn(ctx context.Context) func() bool {
	if ctx == nil || ctx.Done() == nil {
		return func() bool { return true }
	}
	return context.AfterFunc(ctx, func() { c.mu.Lock(); c.cond.Broadcast(); c.mu.Unlock() })
}

// Send queues p for ordered delivery; it blocks while the flow-control window is
// full. With a Store, p is durable when Send returns.
func (c *Channel) Send(p []byte) error { return c.SendContext(context.Background(), p) }

func (c *Channel) SendContext(ctx context.Context, p []byte) error {
	if len(p) > MaxPayload {
		return ErrTooLarge
	}
	stop := c.wakeOn(ctx)
	defer stop()
	c.mu.Lock()
	var fatal error
	defer func() {
		c.mu.Unlock()
		if fatal != nil {
			c.shutdown(fatal)
		}
	}()
	for (c.cfg.Store != nil && c.ackInPersisted < c.ackIn) || (len(c.U) > 0 && (len(c.U) >= c.cfg.WindowMsgs || c.uBytes+len(p) > c.cfg.WindowBytes)) {
		if err := c.sendErrLocked(); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		c.cond.Wait()
	}
	if err := c.sendErrLocked(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.nextSeq == math.MaxUint64 {
		return ErrExhausted
	}
	e := &uent{seq: c.nextSeq, data: append([]byte(nil), p...)}
	if st := c.cfg.Store; st != nil {
		if err := st.Append(StoredMsg{Seq: e.seq, Data: e.data}); err != nil {
			fatal = fmt.Errorf("channel: append: %w", err)
			c.fatal = fatal
			c.cond.Broadcast()
			return err
		}
	}
	c.U = append(c.U, e)
	c.uBytes += len(e.data)
	c.nextSeq++
	c.st.Sent++
	c.cond.Broadcast()
	return nil
}

func (c *Channel) errLocked() error {
	if c.fatal != nil {
		return c.fatal
	}
	if c.closing || c.closed {
		return ErrClosed
	}
	return nil
}

func (c *Channel) sendErrLocked() error {
	if err := c.errLocked(); err != nil {
		return err
	}
	if c.sendClosed {
		return ErrClosed
	}
	return nil
}

// Recv returns the next peer message in order. Without ManualCommit the
// message counts as consumed (and is ACKed) once returned.
func (c *Channel) Recv() ([]byte, error) {
	m, err := c.RecvContext(context.Background())
	return m.Data, err
}

func (c *Channel) RecvContext(ctx context.Context) (Message, error) {
	stop := c.wakeOn(ctx)
	defer stop()
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.inbox) == 0 {
		if c.fatal != nil {
			return Message{}, c.fatal
		}
		if c.closed {
			return Message{}, ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return Message{}, err
		}
		c.cond.Wait()
	}
	if c.fatal != nil {
		return Message{}, c.fatal
	}
	if err := ctx.Err(); err != nil {
		return Message{}, err
	}
	m := c.inbox[0]
	c.inbox[0] = Message{}
	c.inbox = c.inbox[1:]
	if len(c.inbox) == 0 {
		c.inbox = nil // release the backing array (memory-drift fix)
	}
	c.inboxBytes -= len(m.Data)
	c.handedOut = m.Seq
	if c.cfg.ManualCommit {
		c.handedSizes = append(c.handedSizes, len(m.Data))
		c.handedBytes += len(m.Data)
	}
	if !c.cfg.ManualCommit {
		c.consumed = m.Seq
		c.st.Consumed = m.Seq
	}
	return m, nil
}

// Commit marks every message up to and including seq as processed by the
// application (ManualCommit mode). It must not exceed what Recv returned.
func (c *Channel) Commit(seq uint64) error {
	c.mu.Lock()
	if !c.cfg.ManualCommit {
		c.mu.Unlock()
		return fmt.Errorf("%w: Commit needs ManualCommit", ErrBadConfig)
	}
	if err := c.errLocked(); err != nil {
		c.mu.Unlock()
		return err
	}
	if seq > c.handedOut {
		c.mu.Unlock()
		return fmt.Errorf("channel: commit %d beyond last received %d", seq, c.handedOut)
	}
	if seq > c.consumed {
		n := int(seq - c.consumed)
		for _, size := range c.handedSizes[:n] {
			c.handedBytes -= size
		}
		c.handedSizes = c.handedSizes[n:]
		if len(c.handedSizes) == 0 {
			c.handedSizes = nil
		}
		c.consumed = seq
		c.st.Consumed = seq
		c.cond.Broadcast()
	}
	c.mu.Unlock()
	if c.cfg.Store != nil {
		if _, err := c.persistMeta(); err != nil {
			c.shutdown(fmt.Errorf("channel: commit persistence: %w", err))
			return err
		}
	}
	return nil
}

// Flush waits until the peer has ACKed every message queued so far.
func (c *Channel) Flush(timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := c.FlushContext(ctx)
	if err == context.DeadlineExceeded {
		return ErrTimeout
	}
	return err
}

func (c *Channel) FlushContext(ctx context.Context) error {
	stop := c.wakeOn(ctx)
	defer stop()
	c.mu.Lock()
	defer c.mu.Unlock()
	// Snapshot the barrier: later concurrent sends are not part of this flush.
	target := c.nextSeq - 1
	nudged := time.Time{}
	for {
		if c.fatal != nil {
			return c.fatal
		}
		if c.closed {
			return ErrClosed
		}
		if c.ackIn >= target && (c.cfg.Store == nil || c.ackInPersisted >= target) {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if a := c.active; c.ackIn < target && a != nil && !a.dead && time.Since(nudged) > time.Second {
			s := a.s
			c.mu.Unlock()
			s.Rekey()
			c.mu.Lock()
			nudged = time.Now()
		}
		c.waitFor(50 * time.Millisecond)
	}
}

// StopSending permanently freezes outbound admission for this live endpoint.
// Receiving, manual commits, ACK transmission and renewal remain active. The
// freeze is intentionally not a durable close marker: a reopened store can resume.
func (c *Channel) StopSending() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.errLocked(); err != nil {
		return err
	}
	c.sendClosed = true
	c.cond.Broadcast()
	return nil
}

// PrepareCloseContext freezes send admission and waits for the final outbound
// durable ACK barrier, leaving the receive side and sessions running. Both
// operators must independently establish that preparation succeeded before
// closing either endpoint. No automatic peer-close protocol or proof of peer
// consumption is implied. On timeout the send freeze remains in effect.
func (c *Channel) PrepareCloseContext(ctx context.Context) error {
	if err := c.StopSending(); err != nil {
		return err
	}
	return c.FlushContext(ctx)
}

// Close stops new send admission, flushes the admitted outbound barrier (bounded
// by AckWait), and closes every session. It does NOT prove that the peer has
// observed our last inbound ACK. Keep both peers alive until both have flushed.
// The Store belongs to the caller. Repeated Close calls return the first result.
func (c *Channel) Close() error {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.closeDone {
		return c.closeErr
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.cfg.AckWait)
	var err error
	if c.cfg.AutoClose {
		cancel()
		ctx, cancel = context.WithTimeout(context.Background(), c.finalCloseBudget()+c.cfg.AckWait)
		err = c.FinalisePeerCloseContext(ctx)
	} else if c.cfg.PeerClose {
		err = c.PreparePeerCloseContext(ctx)
	} else {
		err = c.PrepareCloseContext(ctx)
	}
	cancel()
	if err == context.DeadlineExceeded {
		err = ErrTimeout
	}
	c.shutdown(nil)
	c.Wait()
	// A concurrent fatal termination must not be hidden by a successful flush.
	c.mu.Lock()
	if c.fatal != nil && err == nil {
		err = c.fatal
	}
	c.mu.Unlock()
	c.closeDone, c.closeErr = true, err
	return err
}

// Abort closes immediately without flushing (unsent or unACKed data remains in
// the Store, if any, for a later resume). Do not call it from a callback that
// runs on a channel goroutine.
func (c *Channel) Abort() {
	c.shutdown(nil)
	c.Wait()
}

func (c *Channel) shutdown(fatal error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if fatal != nil && c.fatal == nil {
		c.fatal = fatal
	}
	if c.cfg.AutoClose && c.peerClose.started && c.peerClose.finalResult == "" {
		c.setFinalLocked(FinalUncertain)
	}
	c.closing, c.closed = true, true
	onEnd := c.onEnd
	var ss []Session
	for _, s := range c.sessions {
		ss = append(ss, s.s)
	}
	c.cond.Broadcast()
	c.mu.Unlock()
	close(c.stop)
	c.cancelLifetime()
	for _, s := range ss {
		s.Close()
	}
	// A worker may initiate shutdown, so it cannot wait for itself. Keep
	// the channel registered until every worker has exited; a durable server
	// must not restore the same store while old workers still use it.
	go func() {
		c.wg.Wait()
		if onEnd != nil {
			onEnd(c)
		}
		close(c.stopped)
	}()
}

// Wait blocks until every internal goroutine has exited (after Close/Abort).
func (c *Channel) Wait() { <-c.stopped }

// Err reports the terminal error, if any.
func (c *Channel) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.errLocked()
}

func (c *Channel) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.st
	s.Acked, s.Received, s.Ordinal = c.ackIn, c.rcvNext-1, c.ordinal
	s.Unacked, s.UnackedBytes = len(c.U), c.uBytes
	s.Buffered, s.BufferedBytes = len(c.inbox)+len(c.reorder), c.inboxBytes+c.reorderBytes
	s.LiveSessions = len(c.sessions)
	s.PeerCloseStarted = c.peerClose.started
	s.PeerClosePrepared = c.peerClose.complete
	s.PeerFinalResult = c.peerClose.finalResult
	if a := c.active; a != nil && !a.dead {
		s.ActiveConfirmedEpochs = a.s.ConfirmedEpochs()
	}
	return s
}

func (c *Channel) waitFor(d time.Duration) {
	t := time.AfterFunc(d, func() { c.mu.Lock(); c.cond.Broadcast(); c.mu.Unlock() })
	c.cond.Wait()
	t.Stop()
}

// violation: the authenticated peer broke the channel protocol. Fail closed.
func (c *Channel) violationLocked(format string, a ...any) error {
	c.st.Violations++
	return fmt.Errorf("%w: %s", ErrViolation, fmt.Sprintf(format, a...))
}

// ---- sessions ---------------------------------------------------------------

// addSession makes s active. At most two sessions are kept: if a third would
// exist, the oldest non-active one is closed (its unACKed data is re-sent).
func (c *Channel) addSession(s Session) (old *sess, ok bool) {
	c.mu.Lock()
	if c.closed || c.peerClose.finalOn != 0 {
		c.mu.Unlock()
		s.Close()
		return nil, false
	}
	var evict []*sess
	for len(c.sessions) >= 2 {
		var oldest *sess
		for _, x := range c.sessions {
			if x != c.active && (oldest == nil || x.id < oldest.id) {
				oldest = x
			}
		}
		if oldest == nil {
			oldest = c.active
		}
		c.markDeadLocked(oldest)
		evict = append(evict, oldest)
	}
	c.nextID++
	se := &sess{s: s, id: c.nextID, born: time.Now()}
	c.sessions[se.id] = se
	old = c.active
	if old != nil && !old.dead {
		old.draining = true
	} else {
		old = nil
	}
	c.active = se
	c.peerClose.complete = false
	c.st.Sessions++
	c.cond.Broadcast()
	c.wg.Add(1)
	c.mu.Unlock()
	for _, x := range evict {
		x.s.Close()
	}
	go c.reader(se)
	return old, true
}

func (c *Channel) markDeadLocked(se *sess) {
	if se.dead {
		return
	}
	se.dead = true
	if se == c.active && c.cfg.AutoClose {
		c.peerClose.complete = false
		c.finalSessionEndedLocked(se)
	}
	c.st.SessionsEnded++
	delete(c.sessions, se.id)
	c.cond.Broadcast()
}

func (c *Channel) reader(se *sess) {
	defer c.wg.Done()
	for {
		b, err := se.s.Recv()
		if err != nil {
			c.mu.Lock()
			c.markDeadLocked(se)
			c.mu.Unlock()
			se.s.Close()
			return
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return
		}
		verr := c.handleLocked(se, b)
		c.cond.Broadcast()
		c.mu.Unlock()
		if verr != nil {
			c.shutdown(verr)
			return
		}
	}
}

func (c *Channel) handleLocked(se *sess, b []byte) error {
	f, err := decode(b)
	if err != nil {
		return c.violationLocked("%v", err)
	}
	if f.ch != c.cfg.ID {
		return c.violationLocked("frame for another channel")
	}
	switch f.typ {
	case typeHello:
		return c.violationLocked("HELLO inside an established session")
	case typeCloseIntent, typeCloseReady, typeCloseFinish, typeCloseReceipt:
		return c.handlePeerCloseLocked(se, f)
	case typeData:
		if c.peerClose.peerKnown && f.n > c.peerClose.peerTarget {
			return c.violationLocked("DATA beyond peer shutdown boundary")
		}
		_, exists := c.reorder[f.n]
		if f.n < c.rcvNext || exists {
			c.st.Duplicates++
			return nil
		}
		if f.n == math.MaxUint64 || f.n-c.consumed > uint64(c.cfg.WindowMsgs) {
			return c.violationLocked("DATA %d beyond window (consumed %d)", f.n, c.consumed)
		}
		if c.inboxBytes+c.reorderBytes+c.handedBytes+len(f.payload) > c.cfg.WindowBytes {
			return c.violationLocked("peer exceeded the byte window")
		}
		c.reorder[f.n] = f.payload
		c.reorderBytes += len(f.payload)
		for {
			p, ok := c.reorder[c.rcvNext]
			if !ok {
				break
			}
			delete(c.reorder, c.rcvNext)
			c.reorderBytes -= len(p)
			c.inbox = append(c.inbox, Message{Seq: c.rcvNext, Data: p})
			c.inboxBytes += len(p)
			c.rcvNext++
		}
		if len(c.reorder) == 0 {
			c.reorder = map[uint64][]byte{} // maps never shrink: replace when empty (memory-drift fix)
		}
	case typeAck:
		if f.n <= c.ackIn {
			return nil // stale or repeated ACK (e.g. from a draining session)
		}
		if f.n > c.maxTx {
			return c.violationLocked("ACK %d for data never transmitted (max %d)", f.n, c.maxTx)
		}
		c.ackIn = f.n
		i := 0
		for i < len(c.U) && c.U[i].seq <= c.ackIn {
			c.uBytes -= len(c.U[i].data)
			c.U[i] = nil
			i++
		}
		c.U = c.U[i:]
		if len(c.U) == 0 {
			c.U = nil
		} else if cap(c.U) > 4096 && len(c.U) < cap(c.U)/4 {
			c.U = append([]*uent(nil), c.U...) // compact the backing array
		}
		c.metaDirty = true
	}
	return nil
}

// ---- sender ----------------------------------------------------------------

func (c *Channel) usableLocked() *sess {
	a := c.active
	if a == nil || a.dead || a.draining || a.s.ConfirmedEpochs() >= c.cfg.NStop {
		return nil
	}
	return a
}

func (c *Channel) ackValueLocked() uint64 {
	if c.cfg.Store != nil {
		return c.ackPersisted // never ACK beyond the durable checkpoint
	}
	return c.consumed
}

func (c *Channel) senderLoop() {
	defer c.wg.Done()
	for {
		c.mu.Lock()
		var a *sess
		var batch []*uent
		var ack []byte
		var control []byte
		for {
			if c.closed {
				c.mu.Unlock()
				return
			}
			a = c.usableLocked()
			if a != nil {
				v := c.ackValueLocked()
				if c.ackDue && v > 0 && (v > c.ackSent || c.ackSentOn != a.id || time.Since(c.ackSentAt) > time.Second) {
					ack = encode(typeAck, c.cfg.ID, v, nil)
					c.ackDue = false
				}
				for _, e := range c.U {
					if e.on == 0 || c.sessions[e.on] == nil {
						batch = append(batch, e)
						if len(batch) == 64 {
							break
						}
					}
				}
				control = c.peerControlLocked(a)
				if ack != nil || len(batch) > 0 || control != nil {
					break
				}
			}
			c.waitFor(100 * time.Millisecond)
		}
		c.mu.Unlock()
		if ack != nil {
			if err := a.s.Send(ack); err == nil {
				c.mu.Lock()
				c.ackSent, c.ackSentOn, c.ackSentAt = beUint(ack), a.id, time.Now()
				c.mu.Unlock()
			}
		}
		if control != nil {
			err := a.s.Send(control)
			c.mu.Lock()
			if err != nil {
				c.markDeadLocked(a)
			} else {
				c.peerControlSentLocked(a, control)
			}
			c.cond.Broadcast()
			c.mu.Unlock()
			if err != nil {
				a.s.Close()
				continue
			}
		}
		for _, e := range batch {
			c.mu.Lock()
			if c.closed || a.dead || a.draining || e.seq <= c.ackIn || a.s.ConfirmedEpochs() >= c.cfg.NStop {
				c.mu.Unlock()
				break
			}
			// Reserve exactly one attempt before calling Send, not a whole batch.
			// A crash between durable reservation and Send leaves ambiguous fate.
			fresh := e.seq > c.maxTx
			if fresh {
				c.maxTx = e.seq
			}
			a.maxSeq = max(a.maxSeq, e.seq)
			c.mu.Unlock()
			if fresh && c.cfg.Store != nil {
				if _, err := c.persistMeta(); err != nil {
					c.shutdown(fmt.Errorf("channel: attempt persistence: %w", err))
					return
				}
			}
			err := a.s.Send(encode(typeData, c.cfg.ID, e.seq, e.data))
			c.mu.Lock()
			if err != nil {
				c.markDeadLocked(a)
				c.mu.Unlock()
				a.s.Close()
				break
			}
			if e.on != 0 {
				c.st.Retransmitted++
			}
			e.on = a.id
			c.mu.Unlock()
		}
	}
}

func beUint(f []byte) uint64 {
	var v uint64
	for _, x := range f[18:26] {
		v = v<<8 | uint64(x)
	}
	return v
}

// ticker: periodic ACKs and durable metadata (ACK checkpoint, receive commit).
func (c *Channel) ticker() {
	defer c.wg.Done()
	t := time.NewTicker(c.cfg.AckInterval)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
		}
		c.mu.Lock()
		save := c.cfg.Store != nil && (c.metaDirty || c.consumed > c.ackPersisted)
		c.mu.Unlock()
		if save {
			if _, err := c.persistMeta(); err != nil {
				c.shutdown(fmt.Errorf("channel: store: %w", err))
				return
			}
		}
		c.mu.Lock()
		c.ackDue = true
		c.cond.Broadcast()
		c.mu.Unlock()
	}
}

// ---- initiator: establishment, replacement, drain --------------------------

func (c *Channel) establish() error {
	var last error
	for i := 0; i < c.cfg.EstablishAttempts; i++ {
		if err := c.lifetime.Err(); err != nil {
			return err
		}
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return ErrClosed
		}
		c.ordinal++ // strictly increasing per channel, durable before use
		ord, inc := c.ordinal, c.inc
		c.mu.Unlock()
		if _, err := c.persistMeta(); err != nil {
			return err
		}
		var s Session
		var err error
		if c.cfg.DialContext != nil {
			s, err = c.cfg.DialContext(c.lifetime)
		} else {
			s, err = c.cfg.Dial()
		}
		if err == nil {
			// HELLO first; FK-1 Send blocks until E0 is confirmed.
			stop := context.AfterFunc(c.lifetime, func() { s.Close() })
			err = s.Send(encode(typeHello, c.cfg.ID, ord, inc[:]))
			if !stop() {
				s.Close()
				return ErrClosed
			}
			if err == nil {
				old, ok := c.addSession(s)
				if !ok {
					return ErrClosed
				}
				c.mu.Lock()
				if old != nil {
					c.st.Replacements++
					c.wg.Add(1)
					go c.drain(old)
				}
				c.mu.Unlock()
				return nil
			}
			s.Close()
		}
		last = err
		c.mu.Lock()
		c.st.EstablishFailures++
		c.mu.Unlock()
		select {
		case <-c.stop:
			return ErrClosed
		case <-c.lifetime.Done():
			return c.lifetime.Err()
		case <-time.After(c.cfg.Backoff << i):
		}
	}
	return last
}

func (c *Channel) controller() {
	defer c.wg.Done()
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
		}
		c.mu.Lock()
		a := c.active
		live := len(c.sessions)
		need := !c.replacing && !c.closing && c.peerClose.finalOn == 0 && time.Now().After(c.cooldown) &&
			(a == nil || a.dead || ((a.s.ConfirmedEpochs() >= c.cfg.NThr ||
				(c.cfg.MaxAge > 0 && time.Since(a.born) >= c.cfg.MaxAge)) && live < 2))
		if need {
			c.replacing = true
		}
		c.mu.Unlock()
		if need {
			err := c.establish()
			c.mu.Lock()
			c.replacing = false
			if err != nil {
				c.cooldown = time.Now().Add(c.cfg.Backoff << c.cfg.EstablishAttempts)
			}
			c.mu.Unlock()
		}
	}
}

// drain retires a superseded session: nudge a turn so its tail is confirmed,
// then require an end-to-end ACK covering everything sent on it. Delivery is
// never inferred from the session's own confirmation counter.
func (c *Channel) drain(old *sess) {
	defer c.wg.Done()
	deadline := time.Now().Add(c.cfg.AckWait)
	nudged, ok := false, false
	for time.Now().Before(deadline) {
		c.mu.Lock()
		if c.closed || old.dead {
			c.mu.Unlock()
			break
		}
		if c.ackIn >= old.maxSeq {
			ok = true
			c.mu.Unlock()
			break
		}
		c.mu.Unlock()
		if !nudged && old.s.Rekey() == nil {
			nudged = true
		}
		select {
		case <-c.stop:
		case <-time.After(50 * time.Millisecond):
		}
	}
	c.mu.Lock()
	if ok {
		c.st.DrainOK++
		old.dead = true
		delete(c.sessions, old.id)
	} else {
		c.st.DrainFailed++
		c.markDeadLocked(old)
	}
	c.cond.Broadcast()
	c.mu.Unlock()
	old.s.Close()
}
