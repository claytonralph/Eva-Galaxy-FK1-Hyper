package channel

import (
	"context"
	"errors"
	"testing"
	"time"
)

// These are deterministic state-boundary tests, not network or disk evidence.
// A real ACK is represented by handleLocked; store completion is deliberately
// held back to exercise the exact interval that used to report false success.
type barrierStore struct {
	entered, release chan struct{}
	fail             error
}

func (s *barrierStore) Load() (*Meta, []StoredMsg, error) { return nil, nil, nil }
func (s *barrierStore) Append(StoredMsg) error            { return nil }
func (s *barrierStore) SaveMeta(m Meta) error {
	if m.AckIn > 0 {
		close(s.entered)
		<-s.release
		return s.fail
	}
	return nil
}
func (s *barrierStore) Truncate(uint64) error { return nil }
func barrierChannel(t *testing.T, st Store) *Channel {
	t.Helper()
	cfg := testConfig(20)
	cfg.ID = NewChannelID()
	cfg.Store = st
	cfg.AckWait = 2 * time.Second
	c, e := newChannel(cfg, false)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.Abort)
	return c
}
func barrierAck(t *testing.T, c *Channel, n uint64) {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maxTx = n
	if e := c.handleLocked(nil, encode(typeAck, c.cfg.ID, n, nil)); e != nil {
		t.Fatal(e)
	}
	c.cond.Broadcast()
}
func TestFlushWaitsForDurableAck(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "success"
		if fail {
			name = "failure"
		}
		t.Run(name, func(t *testing.T) {
			st := &barrierStore{entered: make(chan struct{}), release: make(chan struct{})}
			if fail {
				st.fail = errors.New("injected durable ACK failure")
			}
			c := barrierChannel(t, st)
			if e := c.Send([]byte("x")); e != nil {
				t.Fatal(e)
			}
			barrierAck(t, c, 1)
			go func() {
				if _, e := c.persistMeta(); e != nil {
					c.shutdown(e)
				}
			}()
			select {
			case <-st.entered:
			case <-time.After(time.Second):
				t.Fatal("save not reached")
			}
			if e := c.Flush(30 * time.Millisecond); !errors.Is(e, ErrTimeout) {
				close(st.release)
				t.Fatalf("before persistence: %v", e)
			}
			close(st.release)
			e := c.Flush(time.Second)
			if fail {
				if !errors.Is(e, st.fail) {
					t.Fatalf("failure hidden: %v", e)
				}
			} else if e != nil {
				t.Fatal(e)
			}
		})
	}
}
func TestFlushClosedOrFatalEmpty(t *testing.T) {
	c := barrierChannel(t, nil)
	c.Abort()
	if e := c.Flush(time.Second); !errors.Is(e, ErrClosed) {
		t.Fatalf("closed empty: %v", e)
	}
	d := barrierChannel(t, nil)
	want := errors.New("fatal empty")
	d.shutdown(want)
	if e := d.Flush(time.Second); !errors.Is(e, want) {
		t.Fatalf("fatal empty: %v", e)
	}
}
func TestCloseStopsSendAdmission(t *testing.T) {
	c := barrierChannel(t, nil)
	if e := c.Send([]byte("first")); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() { done <- c.Close() }()
	until := time.Now().Add(time.Second)
	for {
		c.mu.Lock()
		b := c.sendClosed
		c.mu.Unlock()
		if b {
			break
		}
		if time.Now().After(until) {
			t.Fatal("close did not freeze admission")
		}
		time.Sleep(time.Millisecond)
	}
	if e := c.SendContext(context.Background(), []byte("late")); !errors.Is(e, ErrClosed) {
		t.Fatalf("late send: %v", e)
	}
	barrierAck(t, c, 1)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if e := c.Close(); e != nil {
		t.Fatal(e)
	}
	if c.Stats().Sent != 1 {
		t.Fatal("late send admitted")
	}
}
func TestCloseDoesNotHideAbort(t *testing.T) {
	c := barrierChannel(t, nil)
	if e := c.Send([]byte("x")); e != nil {
		t.Fatal(e)
	}
	c.Abort()
	if e := c.Close(); !errors.Is(e, ErrClosed) {
		t.Fatalf("abort hidden: %v", e)
	}
	if e := c.Close(); !errors.Is(e, ErrClosed) {
		t.Fatalf("repeat changed result: %v", e)
	}
}

// A rekey signal identifies a Flush that has captured its initial barrier.
type barrierSession struct {
	Session
	entered chan struct{}
}

func (s *barrierSession) Rekey() error { close(s.entered); return nil }
func TestFlushSnapshotExcludesLaterSend(t *testing.T) {
	c := barrierChannel(t, nil)
	if e := c.Send([]byte("first")); e != nil {
		t.Fatal(e)
	}
	s := &barrierSession{entered: make(chan struct{})}
	c.mu.Lock()
	c.active = &sess{s: s}
	c.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- c.Flush(time.Second) }()
	select {
	case <-s.entered:
	case <-time.After(time.Second):
		t.Fatal("flush did not capture barrier")
	}
	if e := c.Send([]byte("later")); e != nil {
		t.Fatal(e)
	}
	barrierAck(t, c, 1)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	c.mu.Lock()
	c.active = nil
	c.mu.Unlock()
	if got := c.Stats().Unacked; got != 1 {
		t.Fatalf("later send unacked: %d", got)
	}
}

func TestPrepareCloseLeavesReceiveAndCommitActive(t *testing.T) {
	c := barrierChannel(t, nil)
	if err := c.Send([]byte("pending")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := c.StopSending(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.PrepareCloseContext(ctx) }()
	if err := c.Send([]byte("late")); !errors.Is(err, ErrClosed) {
		t.Fatal("late send accepted", err)
	}
	// Receive remains usable while the outgoing barrier is unacknowledged.
	c.mu.Lock()
	err := c.handleLocked(nil, encode(typeData, c.cfg.ID, 1, []byte("incoming")))
	c.cond.Broadcast()
	c.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	m, err := c.RecvContext(ctx)
	if err != nil || string(m.Data) != "incoming" {
		t.Fatal(m, err)
	}
	select {
	case err := <-done:
		t.Fatal("prepared before outbound ACK", err)
	default:
	}
	barrierAck(t, c, 1)
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	if err = c.Err(); err != nil {
		t.Fatal("prepare closed channel", err)
	}
	if err = c.Close(); err != nil {
		t.Fatal(err)
	}
}
func TestPrepareCloseTimeoutKeepsSendFreeze(t *testing.T) {
	c := barrierChannel(t, nil)
	if err := c.Send([]byte("pending")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := c.PrepareCloseContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if err := c.Send([]byte("late")); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	barrierAck(t, c, 1)
	if err := c.PrepareCloseContext(context.Background()); err != nil {
		t.Fatal(err)
	}
}
