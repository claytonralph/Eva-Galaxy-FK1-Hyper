package channel

import (
	"bytes"
	"errors"
	"runtime"
	"testing"
	"time"
)

// ---- harness: a raw (malicious or buggy) peer speaking frames directly ----

func advConfig() Config {
	return Config{NThr: 900, NStop: 990, AckInterval: 5 * time.Millisecond, AckWait: 300 * time.Millisecond,
		Backoff: 2 * time.Millisecond, WindowMsgs: 64, WindowBytes: 1 << 20}
}

type rawToServer struct {
	srv *Server
	raw *fakeEnd
	ch  *Channel
	id  ChannelID
	inc Incarnation
}

// attachRaw: the test plays the initiator against a real Server.
func attachRaw(t *testing.T, scfg ServerConfig) *rawToServer {
	t.Helper()
	if scfg.HelloTimeout == 0 {
		scfg.HelloTimeout = 2 * time.Second
	}
	r := &rawToServer{srv: NewServer(scfg), id: NewChannelID()}
	copy(r.inc[:], "incarnation-0001")
	p := newFakePair(1, 1000, 0)
	go r.srv.Attach(p.end[1])
	r.raw = p.end[0]
	if err := r.raw.Send(encode(typeHello, r.id, 1, r.inc[:])); err != nil {
		t.Fatal(err)
	}
	r.ch = r.srv.Accept()
	return r
}

func waitErr(t *testing.T, c *Channel, want error) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if err := c.Err(); err != nil {
			if want != nil && !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("channel did not fail (want %v); stats %+v", want, c.Stats())
}

func noErrFor(t *testing.T, c *Channel, d time.Duration) {
	t.Helper()
	time.Sleep(d)
	if err := c.Err(); err != nil {
		t.Fatalf("unexpected failure: %v", err)
	}
}

func dataFrame(id ChannelID, seq uint64, p []byte) []byte { return encode(typeData, id, seq, p) }

// ---- responder-side defences ----

func TestAdvMalformedFrames(t *testing.T) {
	cases := map[string]func(id ChannelID) []byte{
		"empty":           func(id ChannelID) []byte { return nil },
		"short":           func(id ChannelID) []byte { return make([]byte, headerLen-1) },
		"bad version":     func(id ChannelID) []byte { b := dataFrame(id, 1, nil); b[0] = 1; return b },
		"unknown type":    func(id ChannelID) []byte { b := dataFrame(id, 1, nil); b[1] = 9; return b },
		"DATA seq 0":      func(id ChannelID) []byte { return dataFrame(id, 0, []byte("x")) },
		"ACK with body":   func(id ChannelID) []byte { return append(encode(typeAck, id, 1, nil), 1) },
		"HELLO in session": func(id ChannelID) []byte { return encode(typeHello, id, 2, make([]byte, 16)) },
		"other channel":   func(id ChannelID) []byte { return dataFrame(NewChannelID(), 1, []byte("x")) },
		"oversized DATA":  func(id ChannelID) []byte { return dataFrame(id, 1, make([]byte, MaxPayload+1)) },
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			r := attachRaw(t, ServerConfig{Channel: advConfig()})
			r.raw.Send(mk(r.id))
			waitErr(t, r.ch, ErrViolation)
		})
	}
}

func TestAdvDataBeyondWindow(t *testing.T) {
	r := attachRaw(t, ServerConfig{Channel: advConfig()})
	r.raw.Send(dataFrame(r.id, 64+1, []byte("x"))) // window is 64 messages, nothing consumed
	waitErr(t, r.ch, ErrViolation)
}

func TestAdvByteWindowFlood(t *testing.T) {
	cfg := advConfig()
	cfg.WindowMsgs = 4096
	r := attachRaw(t, ServerConfig{Channel: cfg})
	big := make([]byte, 64<<10)
	for i := uint64(1); i <= 40; i++ { // 2.5 MiB > 1 MiB window; the application never reads
		r.raw.Send(dataFrame(r.id, i, big))
	}
	waitErr(t, r.ch, ErrViolation)
	if s := r.ch.Stats(); s.BufferedBytes > cfg.WindowBytes {
		t.Fatalf("buffered %d bytes > window %d", s.BufferedBytes, cfg.WindowBytes)
	}
}

func TestAdvDuplicateFloodBounded(t *testing.T) {
	r := attachRaw(t, ServerConfig{Channel: advConfig()})
	for i := 0; i < 20000; i++ {
		r.raw.Send(dataFrame(r.id, 1, []byte("same")))
	}
	noErrFor(t, r.ch, 300*time.Millisecond)
	s := r.ch.Stats()
	if s.Received != 1 || s.Buffered > 1 {
		t.Fatalf("duplicates were buffered: %+v", s)
	}
	if s.Duplicates < 19000 {
		t.Fatalf("duplicates not counted: %+v", s)
	}
	if m, _ := r.ch.Recv(); !bytes.Equal(m, []byte("same")) {
		t.Fatalf("payload %q", m)
	}
}

func TestAdvStaleAndReplayedAttachment(t *testing.T) {
	r := attachRaw(t, ServerConfig{Channel: advConfig()})
	for _, ord := range []uint64{1, 0 /* malformed */} {
		p := newFakePair(2, 1000, 0)
		go p.end[0].Send(encode(typeHello, r.id, max(ord, 1), r.inc[:]))
		if err := r.srv.Attach(p.end[1]); !errors.Is(err, ErrStale) {
			t.Fatalf("replayed ordinal %d: %v", ord, err)
		}
	}
	if s := r.srv.Stats(); s.RefusedStale < 2 {
		t.Fatalf("%+v", s)
	}
}

func TestAdvIncarnationCollision(t *testing.T) {
	r := attachRaw(t, ServerConfig{Channel: advConfig()})
	p := newFakePair(3, 1000, 0)
	go p.end[0].Send(encode(typeHello, r.id, 2, []byte("different-incarn")))
	if err := r.srv.Attach(p.end[1]); !errors.Is(err, ErrIdentity) {
		t.Fatalf("collision accepted: %v", err)
	}
}

func TestAdvReattachEndedChannel(t *testing.T) {
	r := attachRaw(t, ServerConfig{Channel: advConfig()})
	r.ch.Abort()
	p := newFakePair(4, 1000, 0)
	go p.end[0].Send(encode(typeHello, r.id, 2, r.inc[:]))
	if err := r.srv.Attach(p.end[1]); !errors.Is(err, ErrStale) {
		t.Fatalf("ended in-memory channel resurrected: %v", err)
	}
}

func TestAdvHelloTimeout(t *testing.T) {
	srv := NewServer(ServerConfig{Channel: advConfig(), HelloTimeout: 200 * time.Millisecond})
	p := newFakePair(5, 1000, 0) // peer never sends HELLO
	start := time.Now()
	err := srv.Attach(p.end[1])
	if !errors.Is(err, ErrHello) || time.Since(start) > 2*time.Second {
		t.Fatalf("hello timeout: %v after %v", err, time.Since(start))
	}
}

func TestAdvChannelAdmission(t *testing.T) {
	srv := NewServer(ServerConfig{Channel: advConfig(), MaxChannels: 3})
	var errs []error
	for i := 0; i < 5; i++ {
		p := newFakePair(int64(10+i), 1000, 0)
		go p.end[0].Send(encode(typeHello, NewChannelID(), 1, make([]byte, 16)))
		errs = append(errs, srv.Attach(p.end[1]))
	}
	refused := 0
	for _, e := range errs {
		if errors.Is(e, ErrAdmission) {
			refused++
		}
	}
	if refused != 2 {
		t.Fatalf("admission: %v", errs)
	}
}

func TestAdvAtMostTwoSessions(t *testing.T) {
	r := attachRaw(t, ServerConfig{Channel: advConfig()})
	for ord := uint64(2); ord <= 6; ord++ {
		p := newFakePair(int64(20+ord), 1000, 0)
		go p.end[0].Send(encode(typeHello, r.id, ord, r.inc[:]))
		if err := r.srv.Attach(p.end[1]); err != nil {
			t.Fatal(err)
		}
		if n := r.ch.Stats().LiveSessions; n > 2 {
			t.Fatalf("%d live sessions", n)
		}
	}
}

// ---- initiator-side defences ----

type rawResponder struct {
	ini *Channel
	raw *fakeEnd
	id  ChannelID
}

func dialRaw(t *testing.T) *rawResponder {
	t.Helper()
	p := newFakePair(30, 1000, 0)
	cfg := advConfig()
	cfg.ID = NewChannelID()
	used := false
	cfg.Dial = func() (Session, error) {
		if used {
			return nil, errors.New("only one session in this test")
		}
		used = true
		return p.end[0], nil
	}
	ini, err := Dial(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.end[1].Recv()
	if err != nil {
		t.Fatal(err)
	}
	if f, err := decode(b); err != nil || f.typ != typeHello {
		t.Fatalf("expected HELLO: %v", err)
	}
	return &rawResponder{ini: ini, raw: p.end[1], id: cfg.ID}
}

func TestAdvAckForUntransmittedData(t *testing.T) {
	r := dialRaw(t)
	r.ini.Send([]byte("one"))
	time.Sleep(50 * time.Millisecond)
	r.raw.Send(encode(typeAck, r.id, 1000, nil)) // only seq 1 was ever transmitted
	waitErr(t, r.ini, ErrViolation)
}

func TestAdvAckRegressionIgnored(t *testing.T) {
	r := dialRaw(t)
	for i := 0; i < 3; i++ {
		r.ini.Send([]byte{byte(i)})
	}
	time.Sleep(80 * time.Millisecond)
	r.raw.Send(encode(typeAck, r.id, 3, nil))
	r.raw.Send(encode(typeAck, r.id, 1, nil)) // stale ACK: ignored
	r.raw.Send(encode(typeAck, r.id, 3, nil)) // repeated: ignored
	noErrFor(t, r.ini, 200*time.Millisecond)
	if s := r.ini.Stats(); s.Acked != 3 || s.Unacked != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestAdvOversizedSendRefused(t *testing.T) {
	r := dialRaw(t)
	if err := r.ini.Send(make([]byte, MaxPayload+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v", err)
	}
}

func TestAdvConfigValidation(t *testing.T) {
	for name, c := range map[string]Config{
		"NStop beyond confirmable": {NStop: 4095},
		"NThr >= NStop":            {NThr: 4000, NStop: 3000},
		"window too small":         {WindowBytes: 1000},
		"window too large":         {WindowBytes: 64 << 20},
		"manual without store":     {ManualCommit: true},
	} {
		if c.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// ---- bounded memory under hostile input ----

func TestAdvMemoryBoundedUnderHostility(t *testing.T) {
	cfg := advConfig()
	cfg.WindowMsgs = 1 << 20
	r := attachRaw(t, ServerConfig{Channel: cfg})
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	// out-of-order data within the window: legitimate shape, never filled in
	chunk := make([]byte, 8<<10)
	for i := uint64(2); i < 2000; i++ {
		r.raw.Send(dataFrame(r.id, i, chunk))
	}
	waitErr(t, r.ch, ErrViolation) // byte window (1 MiB) exceeded long before 16 MiB arrive
	runtime.GC()
	runtime.ReadMemStats(&after)
	if s := r.ch.Stats(); s.BufferedBytes > cfg.WindowBytes {
		t.Fatalf("buffered %d", s.BufferedBytes)
	}
	t.Logf("heap before %d KiB, after hostile flood %d KiB", before.HeapAlloc>>10, after.HeapAlloc>>10)
}
