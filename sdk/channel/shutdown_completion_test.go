package channel

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// Model a session whose Close is still cleaning up a native child after
// Recv has already stopped. Concurrent Abort/Wait must wait for cleanup.
type delayedCloseSession struct {
	Session
	once             sync.Once
	entered, release chan struct{}
}

func (s *delayedCloseSession) Close() error {
	s.once.Do(func() { close(s.entered); <-s.release })
	return s.Session.Close()
}
func TestConcurrentAbortWaitsForSessionCleanup(t *testing.T) {
	c, err := newChannel(testConfig(20), false)
	if err != nil {
		t.Fatal(err)
	}
	// No worker is needed for this boundary; shutdown must still await Close.
	s := &delayedCloseSession{entered: make(chan struct{}), release: make(chan struct{})}
	// Use a no-op base session for Close only.
	s.Session = closeOnlySession{}
	c.sessions[1] = &sess{s: s}
	first, second := make(chan struct{}), make(chan struct{})
	go func() { c.Abort(); close(first) }()
	<-s.entered
	go func() { c.Abort(); close(second) }()
	select {
	case <-second:
		close(s.release)
		t.Fatal("concurrent Abort returned before cleanup")
	case <-time.After(30 * time.Millisecond):
	}
	close(s.release)
	for _, done := range []chan struct{}{first, second} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("shutdown stuck")
		}
	}
}

type closeOnlySession struct{ Session }

func (closeOnlySession) Close() error { return nil }

func TestServerRejectsAttachmentWhileShutdownPending(t *testing.T) {
	cfg := testConfig(20)
	id := NewChannelID()
	inc := Incarnation{1}
	srv := NewServer(ServerConfig{Channel: cfg})
	srv.mu.Lock()
	c, e := srv.openLocked(frame{ch: id, inc: inc, n: 1})
	srv.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	s := &delayedCloseSession{Session: closeOnlySession{}, entered: make(chan struct{}), release: make(chan struct{})}
	c.mu.Lock()
	c.sessions[1] = &sess{s: s}
	c.mu.Unlock()
	done := make(chan struct{})
	go func() { c.Abort(); close(done) }()
	<-s.entered
	srv.mu.Lock()
	registered := srv.chans[id] == c
	srv.mu.Unlock()
	if !registered {
		close(s.release)
		t.Fatal("channel removed during cleanup")
	}
	raw := &helloOnlySession{hello: encode(typeHello, id, 2, inc[:])}
	if e = srv.Attach(raw); !errors.Is(e, ErrClosed) {
		close(s.release)
		t.Fatalf("attachment: %v", e)
	}
	close(s.release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("shutdown stuck")
	}
	srv.mu.Lock()
	_, exists := srv.chans[id]
	srv.mu.Unlock()
	if exists {
		t.Fatal("channel retained after cleanup")
	}
	srv.Close()
	if _, e = srv.AcceptContext(context.Background()); !errors.Is(e, ErrClosed) {
		t.Fatal(e)
	}
}

type helloOnlySession struct {
	closeOnlySession
	hello []byte
}

func (s *helloOnlySession) Recv() ([]byte, error) { return s.hello, nil }

func TestDialContextCancelsInitialEstablishment(t *testing.T) {
	cfg := testConfig(20)
	cfg.ID = NewChannelID()
	entered := make(chan struct{})
	cfg.DialContext = func(ctx context.Context) (Session, error) { close(entered); <-ctx.Done(); return nil, ctx.Err() }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, e := DialContext(ctx, cfg); done <- e }()
	<-entered
	cancel()
	select {
	case e := <-done:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("dial did not cancel")
	}
}
