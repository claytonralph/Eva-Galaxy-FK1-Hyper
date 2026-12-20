package channel

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"testing"
	"time"
)

// testConfig: small windows and fast timers for the in-memory model.
func testConfig(capE uint64) Config {
	return Config{NThr: capE - 6, NStop: capE - 2, AckInterval: 5 * time.Millisecond, AckWait: 400 * time.Millisecond,
		Backoff: 2 * time.Millisecond, EstablishAttempts: 6, WindowMsgs: 128, WindowBytes: 1 << 20}
}

type worldOpts struct {
	durable, manual bool
}

// runWorld: both directions concurrently; payload = 8-byte counter + padding.
// Verifies exactly-once, in-order delivery in both directions.
func runWorld(t *testing.T, seed int64, msgs int, o worldOpts) (Stats, Stats, *fakeWorld) {
	rng := rand.New(rand.NewSource(seed))
	capE := uint64(12 + rng.Intn(28))
	w := &fakeWorld{rng: rng, cap: capE, pAbort: []float64{0, 0.002, 0.01}[rng.Intn(3)], pDialFail: []float64{0, 0.1, 0.3}[rng.Intn(3)]}
	base := testConfig(capE)
	scfg := ServerConfig{Channel: base}
	if o.manual {
		scfg.Channel.ManualCommit = true
	}
	var iniStore Store
	if o.durable {
		dir := t.TempDir()
		scfg.StoreFor = func(id ChannelID) (Store, error) {
			fs, err := OpenFileStore(fmt.Sprintf("%s/resp-%x", dir, id[:4]))
			if fs != nil {
				fs.NoSync = true
			}
			return fs, err
		}
		fs, _ := OpenFileStore(dir + "/ini")
		fs.NoSync = true
		iniStore = fs
	}
	w.srv = NewServer(scfg)
	cfg := base
	cfg.ID = NewChannelID()
	cfg.Dial = w.dial
	cfg.Store = iniStore
	cfg.ManualCommit = o.manual
	ini, err := Dial(cfg)
	if err != nil {
		t.Fatalf("seed %d: dial: %v", seed, err)
	}
	resp := w.srv.Accept()
	send := func(c *Channel, r *rand.Rand) {
		for i := 1; i <= msgs; i++ {
			b := make([]byte, 8+r.Intn(64))
			binary.BigEndian.PutUint64(b, uint64(i))
			if err := c.Send(b); err != nil {
				t.Errorf("seed %d: send %d: %v", seed, i, err)
				return
			}
			time.Sleep(time.Duration(300+r.Intn(1500)) * time.Microsecond)
		}
	}
	recv := func(c *Channel, who string, done chan<- error) {
		for i := 1; i <= msgs; i++ {
			m, err := c.RecvContext(t.Context())
			if err != nil {
				done <- fmt.Errorf("%s recv %d: %v", who, i, err)
				return
			}
			if got := binary.BigEndian.Uint64(m.Data); got != uint64(i) || m.Seq != uint64(i) {
				done <- fmt.Errorf("%s: got %d (seq %d) want %d", who, got, m.Seq, i)
				return
			}
			if o.manual {
				c.Commit(m.Seq)
			}
		}
		done <- nil
	}
	d1, d2 := make(chan error, 1), make(chan error, 1)
	go recv(resp, "responder", d1)
	go recv(ini, "initiator", d2)
	go send(ini, rand.New(rand.NewSource(seed+1)))
	go send(resp, rand.New(rand.NewSource(seed+2)))
	timeout := time.After(90 * time.Second)
	for _, d := range []chan error{d1, d2} {
		select {
		case err := <-d:
			if err != nil {
				t.Fatalf("seed %d (cap %d pAbort %.3f pDial %.1f %+v): %v\nini %+v\nresp %+v", seed, capE, w.pAbort, w.pDialFail, o, err, ini.Stats(), resp.Stats())
			}
		case <-timeout:
			t.Fatalf("seed %d (cap %d pAbort %.3f pDial %.1f %+v): timeout\nini %+v\nresp %+v", seed, capE, w.pAbort, w.pDialFail, o, ini.Stats(), resp.Stats())
		}
	}
	if err := ini.Flush(30 * time.Second); err != nil {
		t.Fatalf("seed %d: initiator flush: %v %+v", seed, err, ini.Stats())
	}
	if err := resp.Flush(30 * time.Second); err != nil {
		t.Fatalf("seed %d: responder flush: %v %+v", seed, err, resp.Stats())
	}
	si, sr := ini.Stats(), resp.Stats()
	ini.Close()
	resp.Close()
	if si.LiveSessions > 2 || sr.LiveSessions > 2 {
		t.Fatalf("seed %d: more than two live sessions", seed)
	}
	return si, sr, w
}

func propertyRun(t *testing.T, n, msgs int, o worldOpts) {
	var repl, drainFail, retx, dup, hz, ex, df, viol int64
	for seed := int64(1); seed <= int64(n); seed++ {
		si, sr, w := runWorld(t, seed, msgs, o)
		if si.Received != uint64(msgs) || sr.Received != uint64(msgs) || si.Acked != uint64(msgs) || sr.Acked != uint64(msgs) {
			t.Fatalf("seed %d: incomplete: ini %+v resp %+v", seed, si, sr)
		}
		repl += int64(si.Replacements)
		drainFail += int64(si.DrainFailed)
		retx += int64(si.Retransmitted + sr.Retransmitted)
		dup += int64(si.Duplicates + sr.Duplicates)
		viol += int64(si.Violations + sr.Violations)
		hz += w.hazards.Load()
		ex += w.exhausted.Load()
		df += w.dialFails.Load()
	}
	t.Logf("worlds=%d msgs/dir=%d opts=%+v: exactly-once in-order both directions in every world", n, msgs, o)
	t.Logf("replacements=%d drain_failures=%d retransmitted=%d duplicates=%d hazard_aborts=%d exhaustions=%d dial_failures=%d violations=%d",
		repl, drainFail, retx, dup, hz, ex, df, viol)
	if viol != 0 {
		t.Fatalf("false-positive protocol violations: %d", viol)
	}
	if hz == 0 || repl == 0 {
		t.Fatalf("fault model did not exercise the hazards")
	}
}

func TestPropertyInMemory(t *testing.T) {
	n := 100
	if testing.Short() {
		n = 20
	}
	propertyRun(t, n, 500, worldOpts{})
}

func TestPropertyDurableManualCommit(t *testing.T) {
	n := 40
	if testing.Short() {
		n = 10
	}
	propertyRun(t, n, 400, worldOpts{durable: true, manual: true})
}
