package channel

import (
	"context"
	"errors"
	"math/rand"
	"testing"
	"time"
)

func TestServerCloseAbortsAdmittedChannel(t *testing.T) {
	w := &fakeWorld{rng: rand.New(rand.NewSource(42)), cap: 20}
	w.srv = NewServer(ServerConfig{Channel: testConfig(20)})
	cfg := testConfig(20)
	cfg.ID, cfg.Dial = NewChannelID(), w.dial
	a, err := Dial(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Abort()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	b, err := w.srv.AcceptContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	w.srv.Close()
	w.srv.Close()
	if _, err := w.srv.AcceptContext(ctx); !errors.Is(err, ErrClosed) {
		t.Fatalf("accept: %v", err)
	}
	if err := b.Send([]byte("late")); !errors.Is(err, ErrClosed) {
		t.Fatalf("send: %v", err)
	}
	b.Wait()
}

func TestServerCloseWakesAccept(t *testing.T) {
	s := NewServer(ServerConfig{Channel: testConfig(20)})
	done := make(chan error, 1)
	go func() { _, err := s.AcceptContext(context.Background()); done <- err }()
	s.Close()
	select {
	case err := <-done:
		if !errors.Is(err, ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("accept hung")
	}
}
