package channel

import (
	"errors"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"
)

// ---------- FK-1-faithful in-memory session model ----------
//
// Encodes the FK-1 v0.3 facts the channel layer depends on (HYPERVELOCITY IV):
//  - E0 must complete before data can be sent (Send blocks until then);
//  - data sealed in send epoch e is released to the receiver only when the
//    receiver has verified the peer's LOCK for epoch e (auth > e);
//  - in each turn the RESPONDER confirms first; the INITIATOR releases one flight
//    later; either side may initiate a turn;
//  - an abort or a local Close discards unreleased data on both sides; released
//    data stays readable;
//  - LOCK capacity: renewal number cap fails the session (fail-closed).

var errFakeClosed = errors.New("fake: session closed")

type fmsg struct {
	epoch uint64
	data  []byte
}

type fakePair struct {
	mu        sync.Mutex
	cond      *sync.Cond
	end       [2]*fakeEnd
	e0        bool
	closed    bool
	turns     uint64 // completed LOCK epochs (E0 = 1)
	cap       uint64
	rng       *rand.Rand
	pAbort    float64
	hazards   *atomic.Int64 // aborts between responder confirmation and initiator release
	exhausted *atomic.Int64
	rekey     bool
}

type fakeEnd struct {
	p         *fakePair
	side      int
	sendEpoch uint64
	confirmed uint64
	auth      uint64
	pending   []fmsg
	ready     [][]byte
}

func (p *fakePair) abortLocked() {
	if p.closed {
		return
	}
	p.closed = true
	for _, e := range p.end {
		e.pending = nil // unreleased data is discarded (dropPendingLocked)
	}
	p.cond.Broadcast()
}

func (e *fakeEnd) releaseLocked() {
	i := 0
	for i < len(e.pending) && e.pending[i].epoch < e.auth {
		e.ready = append(e.ready, e.pending[i].data)
		i++
	}
	e.pending = e.pending[i:]
}

func (p *fakePair) engine() {
	for {
		time.Sleep(time.Duration(500+p.rng.Intn(2500)) * time.Microsecond)
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return
		}
		if !p.e0 { // establishment turn E0
			p.e0 = true
			p.turns = 1
			for _, e := range p.end {
				e.confirmed, e.auth, e.sendEpoch = 1, 1, 1
			}
			p.cond.Broadcast()
			p.mu.Unlock()
			continue
		}
		if p.rng.Float64() < p.pAbort {
			p.abortLocked()
			p.mu.Unlock()
			return
		}
		if !(p.rekey || p.rng.Float64() < 0.35) {
			p.mu.Unlock()
			continue
		}
		p.rekey = false
		if p.turns >= p.cap { // renewal would need LOCK epoch == capacity: refused, session aborts
			p.exhausted.Add(1)
			p.abortLocked()
			p.mu.Unlock()
			return
		}
		ini := p.rng.Intn(2)
		I, R := p.end[ini], p.end[1-ini]
		// phase 1: responder verifies LOCK_I -> confirms and releases
		R.confirmed++
		R.auth++
		R.releaseLocked()
		I.sendEpoch++
		R.sendEpoch++
		p.cond.Broadcast()
		p.mu.Unlock()
		time.Sleep(time.Duration(p.rng.Intn(2000)) * time.Microsecond)
		p.mu.Lock()
		if p.closed {
			p.hazards.Add(1)
			p.mu.Unlock()
			return
		}
		if p.rng.Float64() < p.pAbort*3 { // fault exactly in the hazard window
			p.hazards.Add(1)
			p.abortLocked()
			p.mu.Unlock()
			return
		}
		// phase 2: initiator verifies LOCK_R -> confirms and releases
		I.confirmed++
		I.auth++
		I.releaseLocked()
		p.turns++
		p.cond.Broadcast()
		p.mu.Unlock()
	}
}

func (e *fakeEnd) Send(b []byte) error {
	p := e.p
	p.mu.Lock()
	defer p.mu.Unlock()
	for !p.e0 && !p.closed {
		p.cond.Wait()
	}
	if p.closed {
		return errFakeClosed
	}
	peer := p.end[1-e.side]
	peer.pending = append(peer.pending, fmsg{e.sendEpoch, append([]byte(nil), b...)})
	return nil
}

func (e *fakeEnd) Recv() ([]byte, error) {
	p := e.p
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(e.ready) == 0 {
		if p.closed {
			return nil, errFakeClosed
		}
		p.cond.Wait()
	}
	m := e.ready[0]
	e.ready = e.ready[1:]
	return m, nil
}

func (e *fakeEnd) Rekey() error { e.p.mu.Lock(); e.p.rekey = true; e.p.mu.Unlock(); return nil }
func (e *fakeEnd) ConfirmedEpochs() uint64 {
	e.p.mu.Lock()
	defer e.p.mu.Unlock()
	return e.confirmed
}
func (e *fakeEnd) Err() error {
	e.p.mu.Lock()
	defer e.p.mu.Unlock()
	if e.p.closed {
		return errFakeClosed
	}
	return nil
}
func (e *fakeEnd) Close() error { e.p.mu.Lock(); e.p.abortLocked(); e.p.mu.Unlock(); return nil }

type fakeWorld struct {
	rng                  *rand.Rand
	mu                   sync.Mutex
	srv                  *Server
	attachErr            atomic.Int64
	cap                  uint64
	pAbort, pDialFail    float64
	hazards, exhausted   atomic.Int64
	dials, dialFails     atomic.Int64
}

func (w *fakeWorld) dial() (Session, error) {
	w.mu.Lock()
	fail := w.rng.Float64() < w.pDialFail
	seed := w.rng.Int63()
	srv := w.srv
	w.mu.Unlock()
	w.dials.Add(1)
	if fail {
		w.dialFails.Add(1)
		return nil, errors.New("fake: establishment failed")
	}
	p := &fakePair{cap: w.cap, rng: rand.New(rand.NewSource(seed)), pAbort: w.pAbort, hazards: &w.hazards, exhausted: &w.exhausted}
	p.cond = sync.NewCond(&p.mu)
	p.end[0], p.end[1] = &fakeEnd{p: p, side: 0}, &fakeEnd{p: p, side: 1}
	go p.engine()
	go func() {
		if srv == nil || srv.Attach(p.end[1]) != nil {
			p.end[1].Close()
			w.attachErr.Add(1)
		}
	}()
	return p.end[0], nil
}


// newFakePair returns a connected pair whose engine runs with the given capacity.
func newFakePair(seed int64, capE uint64, pAbort float64) *fakePair {
	var h, x atomic.Int64
	p := &fakePair{cap: capE, rng: rand.New(rand.NewSource(seed)), pAbort: pAbort, hazards: &h, exhausted: &x}
	p.cond = sync.NewCond(&p.mu)
	p.end[0], p.end[1] = &fakeEnd{p: p, side: 0}, &fakeEnd{p: p, side: 1}
	go p.engine()
	return p
}
