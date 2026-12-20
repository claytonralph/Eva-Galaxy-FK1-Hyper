package channel

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"
)

func FuzzDecode(f *testing.F) {
	id := ChannelID{1, 2, 3}
	f.Add(encode(typeHello, id, 1, make([]byte, 16)))
	f.Add(encode(typeData, id, 7, []byte("payload")))
	f.Add(encode(typeAck, id, 1<<63, nil))
	f.Add(encode(typeCloseIntent, id, 0, nil))
	f.Add(encode(typeCloseReady, id, 3, make([]byte, 8)))
	f.Add(encode(typeCloseFinish, id, 3, make([]byte, 8)))
	f.Add(encode(typeCloseReceipt, id, 3, make([]byte, 8)))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		fr, err := decode(b)
		if err != nil {
			return
		}
		var body []byte
		switch fr.typ {
		case typeHello:
			body = fr.inc[:]
		case typeData, typeCloseReady, typeCloseFinish, typeCloseReceipt:
			body = fr.payload
		}
		if re := encode(fr.typ, fr.ch, fr.n, body); !bytes.Equal(re, b) {
			t.Fatalf("decode/encode mismatch")
		}
		if fr.typ == typeData && (fr.n == 0 || len(fr.payload) > MaxPayload) {
			t.Fatalf("accepted out-of-range DATA")
		}
	})
}

// FuzzResponderFrames feeds an arbitrary frame stream (length-prefixed chunks)
// from an authenticated-but-hostile peer into a real responder channel. The
// channel must never panic, never buffer beyond its byte window, and must
// either keep working or fail closed.
func FuzzResponderFrames(f *testing.F) {
	id := ChannelID{9}
	seed := func(frames ...[]byte) []byte {
		var out []byte
		for _, fr := range frames {
			out = binary.BigEndian.AppendUint16(out, uint16(len(fr)))
			out = append(out, fr...)
		}
		return out
	}
	f.Add(seed(encode(typeData, id, 1, []byte("a")), encode(typeData, id, 3, []byte("c")), encode(typeData, id, 2, []byte("b"))))
	f.Add(seed(encode(typeAck, id, 5, nil), encode(typeData, id, 1<<62, nil)))
	f.Add(seed(encode(typeHello, id, 9, make([]byte, 16))))
	f.Fuzz(func(t *testing.T, stream []byte) {
		if len(stream) > 1<<20 {
			return
		}
		cfg := advConfig()
		srv := NewServer(ServerConfig{Channel: cfg, HelloTimeout: time.Second})
		p := newFakePair(1, 1000, 0)
		defer p.end[0].Close()
		var inc Incarnation
		if err := p.end[0].Send(encode(typeHello, id, 1, inc[:])); err != nil {
			t.Fatal(err)
		}
		// Do not race application acceptance against completion of Attach.
		// Any attachment or teardown hang is a failure, not silent lost coverage.
		attached := make(chan error, 1)
		go func() { attached <- srv.Attach(p.end[1]) }()
		select {
		case err := <-attached:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("attachment did not finish")
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		ch, err := srv.AcceptContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; len(stream) >= 2 && i < 256; i++ {
			n := int(binary.BigEndian.Uint16(stream))
			stream = stream[2:]
			if n > len(stream) {
				n = len(stream)
			}
			fr := append([]byte(nil), stream[:n]...)
			stream = stream[n:]
			if len(fr) >= 18 {
				copy(fr[2:18], id[:]) // mostly target the right channel
			}
			if err := p.end[0].Send(fr); err != nil {
				break
			}
		}
		deadline := time.Now().Add(30 * time.Millisecond)
		for time.Now().Before(deadline) {
			if s := ch.Stats(); s.BufferedBytes > cfg.WindowBytes {
				t.Fatalf("buffered %d > window", s.BufferedBytes)
			}
			time.Sleep(10 * time.Millisecond)
		}
		done := make(chan struct{})
		go func() { ch.Abort(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("responder abort did not finish")
		}
	})
}

// Deterministic handler fuzzing complements, rather than replaces, the timed
// asynchronous integration fuzzer. No sleeps, no transport goroutines.
func FuzzResponderHandler(f *testing.F) {
	id := ChannelID{9}
	seed := func(frames ...[]byte) []byte {
		var out []byte
		for _, fr := range frames {
			out = binary.BigEndian.AppendUint16(out, uint16(len(fr)))
			out = append(out, fr...)
		}
		return out
	}
	f.Add(seed(encode(typeData, id, 1, []byte("one")), encode(typeData, id, 3, []byte("three")), encode(typeData, id, 2, []byte("two"))))
	f.Add(seed(encode(typeAck, id, 1, nil)))
	f.Add(seed(encode(typeData, id, 65, nil)))
	f.Add(seed(encode(typeHello, id, 1, make([]byte, 16))))
	f.Fuzz(func(t *testing.T, stream []byte) {
		if len(stream) > 1<<20 {
			return
		}
		cfg := advConfig()
		cfg.ID = id
		c, err := newChannel(cfg, false)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; len(stream) >= 2 && i < 256; i++ {
			n := min(int(binary.BigEndian.Uint16(stream)), len(stream)-2)
			stream = stream[2:]
			fr := bytes.Clone(stream[:n])
			stream = stream[n:]
			if len(fr) >= 18 {
				copy(fr[2:18], id[:])
			}
			err = c.handleLocked(nil, fr)
			if c.inboxBytes+c.reorderBytes+c.handedBytes > cfg.WindowBytes || len(c.inbox)+len(c.reorder) > cfg.WindowMsgs {
				t.Fatal("window exceeded")
			}
			if c.ackIn > c.maxTx {
				t.Fatal("invalid ACK advanced")
			}
			if err != nil {
				return
			}
		}
	})
}
