package channel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// ---- shutdown and cancellation races ----

func TestRaceCloseDuringTraffic(t *testing.T) {
	base := runtime.NumGoroutine()
	for i := 0; i < 30; i++ {
		rng := rand.New(rand.NewSource(int64(i)))
		w := &fakeWorld{rng: rand.New(rand.NewSource(int64(1000 + i))), cap: 20, pAbort: 0.005, pDialFail: 0.1}
		w.srv = NewServer(ServerConfig{Channel: testConfig(20)})
		cfg := testConfig(20)
		cfg.ID, cfg.Dial = NewChannelID(), w.dial
		ini, err := Dial(cfg)
		if err != nil {
			t.Fatal(err)
		}
		resp := w.srv.Accept()
		var wg sync.WaitGroup
		for _, c := range []*Channel{ini, resp} {
			wg.Add(2)
			go func(c *Channel) {
				defer wg.Done()
				for c.Send([]byte("x")) == nil {
					time.Sleep(200 * time.Microsecond)
				}
			}(c)
			go func(c *Channel) {
				defer wg.Done()
				for {
					if _, err := c.Recv(); err != nil {
						return
					}
				}
			}(c)
		}
		time.Sleep(time.Duration(rng.Intn(300)) * time.Millisecond)
		done := make(chan struct{})
		go func() {
			if i%2 == 0 {
				ini.Abort()
			} else {
				ini.Close()
			}
			resp.Abort()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("iteration %d: Close/Abort hung", i)
		}
		wg.Wait()
		if err := ini.Send([]byte("late")); !errors.Is(err, ErrClosed) {
			t.Fatalf("send after close: %v", err)
		}
	}
	time.Sleep(300 * time.Millisecond) // fake engines notice closure
	if n := runtime.NumGoroutine(); n > base+5 {
		buf := make([]byte, 1<<16)
		t.Fatalf("goroutine leak: %d -> %d\n%s", base, n, buf[:runtime.Stack(buf, true)])
	}
}

func TestRaceCloseDuringEstablishAndDrain(t *testing.T) {
	for i := 0; i < 20; i++ {
		w := &fakeWorld{rng: rand.New(rand.NewSource(int64(100 + i))), cap: 14}
		w.srv = NewServer(ServerConfig{Channel: testConfig(14)})
		cfg := testConfig(14)
		cfg.ID = NewChannelID()
		slow := false
		var mu sync.Mutex
		cfg.Dial = func() (Session, error) {
			mu.Lock()
			s := slow
			slow = true
			mu.Unlock()
			if s {
				time.Sleep(time.Duration(i*10) * time.Millisecond) // replacement in progress at Close
			}
			return w.dial()
		}
		ini, err := Dial(cfg)
		if err != nil {
			t.Fatal(err)
		}
		resp := w.srv.Accept()
		go func() {
			for {
				if _, err := resp.Recv(); err != nil {
					return
				}
			}
		}()
		for k := 0; k < 50; k++ {
			ini.Send([]byte("y"))
		}
		time.Sleep(time.Duration(20+i*7) * time.Millisecond)
		t0 := time.Now()
		ini.Abort()
		resp.Abort()
		if d := time.Since(t0); d > 5*time.Second {
			t.Fatalf("abort took %v", d)
		}
	}
}

func TestContextCancellation(t *testing.T) {
	r := dialRaw(t) // raw responder never ACKs: the window fills
	for i := 0; i < 64; i++ {
		if err := r.ini.Send([]byte("w")); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := r.ini.SendContext(ctx, []byte("blocked")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("SendContext: %v", err)
	}
	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel2() }()
	if _, err := r.ini.RecvContext(ctx2); !errors.Is(err, context.Canceled) {
		t.Fatalf("RecvContext: %v", err)
	}
	if err := r.ini.Flush(80 * time.Millisecond); !errors.Is(err, ErrTimeout) {
		t.Fatalf("Flush: %v", err)
	}
	r.ini.Abort()
	if err := r.ini.SendContext(context.Background(), []byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("after abort: %v", err)
	}
}

// ---- durability: crash and resume ----

func openFS(t *testing.T, dir string) *FileStore {
	fs, err := OpenFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	fs.NoSync = true
	return fs
}

func TestInitiatorCrashResume(t *testing.T) {
	for seed := int64(1); seed <= 8; seed++ {
		rng := rand.New(rand.NewSource(seed))
		w := &fakeWorld{rng: rand.New(rand.NewSource(seed + 99)), cap: 30, pAbort: 0.002}
		w.srv = NewServer(ServerConfig{Channel: testConfig(30)})
		dir := t.TempDir()
		cfg := testConfig(30)
		cfg.ID, cfg.Dial = NewChannelID(), w.dial
		const N = 1500
		var got []uint64
		var gmu sync.Mutex
		var resp *Channel
		recvDone := make(chan struct{})
		sent := 0
		crashes := 0
		for sent < N {
			fs := openFS(t, dir)
			cfg.Store = fs
			ini, err := Dial(cfg)
			if err != nil {
				t.Fatalf("seed %d resume: %v", seed, err)
			}
			if resp == nil {
				resp = w.srv.Accept()
				go func() {
					defer close(recvDone)
					for len(got) < N {
						m, err := resp.Recv()
						if err != nil {
							return
						}
						gmu.Lock()
						got = append(got, binary.BigEndian.Uint64(m))
						gmu.Unlock()
					}
				}()
			}
			stopAt := sent + 1 + rng.Intn(500)
			for sent < N && sent < stopAt {
				b := make([]byte, 8)
				binary.BigEndian.PutUint64(b, uint64(sent+1))
				if err := ini.Send(b); err != nil {
					t.Fatalf("send: %v", err)
				}
				sent++ // Send returned: durable, so it must be delivered
			}
			if sent < N {
				ini.Abort() // crash: no flush; sessions die abruptly
				fs.Close()
				crashes++
				continue
			}
			if err := ini.Flush(30 * time.Second); err != nil {
				t.Fatalf("seed %d flush: %v %+v", seed, err, ini.Stats())
			}
			ini.Close()
			fs.Close()
		}
		select {
		case <-recvDone:
		case <-time.After(30 * time.Second):
			t.Fatalf("seed %d: receiver stalled at %d", seed, len(got))
		}
		for i, v := range got {
			if v != uint64(i+1) {
				t.Fatalf("seed %d: position %d got %d (crashes %d)", seed, i, v, crashes)
			}
		}
		resp.Abort()
		t.Logf("seed %d: %d messages, %d initiator crashes, responder saw exactly-once in-order (dups suppressed %d)", seed, N, crashes, resp.Stats().Duplicates)
	}
}

func TestResponderCrashRestoreAtLeastOnce(t *testing.T) {
	for seed := int64(1); seed <= 6; seed++ {
		rng := rand.New(rand.NewSource(seed))
		w := &fakeWorld{rng: rand.New(rand.NewSource(seed + 99)), cap: 30, pAbort: 0.002}
		dir := t.TempDir()
		mkServer := func() *Server {
			sc := ServerConfig{Channel: testConfig(30)}
			sc.Channel.ManualCommit = true
			sc.StoreFor = func(id ChannelID) (Store, error) { return openFS(t, filepath.Join(dir, "resp")), nil }
			return NewServer(sc)
		}
		w.mu.Lock()
		w.srv = mkServer()
		w.mu.Unlock()
		cfg := testConfig(30)
		cfg.ID, cfg.Dial = NewChannelID(), w.dial
		cfg.Store = openFS(t, filepath.Join(dir, "ini"))
		ini, err := Dial(cfg)
		if err != nil {
			t.Fatal(err)
		}
		const N = 1200
		go func() {
			for i := 1; i <= N; i++ {
				b := make([]byte, 8)
				binary.BigEndian.PutUint64(b, uint64(i))
				if ini.Send(b) != nil {
					return
				}
				time.Sleep(100 * time.Microsecond)
			}
		}()
		var processed []uint64 // what the application "did" (may repeat after a crash)
		committed := uint64(0)
		dupAfterCrash, crashes := 0, 0
		for len(processed) == 0 || committed < N {
			w.mu.Lock()
			srv := w.srv
			w.mu.Unlock()
			resp := srv.Accept()
			crashAt := committed + 1 + uint64(rng.Intn(400))
			for {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				m, err := resp.RecvContext(ctx)
				cancel()
				if err != nil {
					t.Fatalf("seed %d recv: %v", seed, err)
				}
				v := binary.BigEndian.Uint64(m.Data)
				if v != m.Seq {
					t.Fatalf("payload %d at seq %d", v, m.Seq)
				}
				if v <= committed {
					dupAfterCrash++ // redelivered: was received but not committed before the crash
				} else if len(processed) > 0 && v != processed[len(processed)-1]+1 && v != committed+1 {
					t.Fatalf("seed %d: gap: %d after %d", seed, v, processed[len(processed)-1])
				}
				processed = append(processed, v)
				if v%7 == 0 || v == N { // the application commits after processing, in batches
					resp.Commit(v)
					committed = v
				}
				if committed >= N {
					break
				}
				if v >= crashAt && crashes < 4 {
					resp.Abort() // responder process crash: uncommitted messages will be redelivered
					crashes++
					w.mu.Lock()
					w.srv = mkServer() // "restart": new Server, same durable stores
					w.mu.Unlock()
					break
				}
			}
			if committed >= N {
				time.Sleep(50 * time.Millisecond)
				ini.Flush(30 * time.Second)
				ini.Abort()
				resp.Abort()
				break
			}
		}
		seen := map[uint64]bool{}
		for _, v := range processed {
			seen[v] = true
		}
		for i := uint64(1); i <= N; i++ {
			if !seen[i] {
				t.Fatalf("seed %d: message %d lost", seed, i)
			}
		}
		t.Logf("seed %d: %d messages, %d responder crashes: none lost; %d redelivered (all received-but-uncommitted at a crash)", seed, N, crashes, dupAfterCrash)
	}
}

func TestFileStoreTornWriteAndCompaction(t *testing.T) {
	dir := t.TempDir()
	fs := openFS(t, dir)
	if m, out, err := fs.Load(); m != nil || len(out) != 0 || err != nil {
		t.Fatal(m, out, err)
	}
	fs.SaveMeta(Meta{ID: ChannelID{1}, Initiator: true})
	for i := uint64(1); i <= 3000; i++ {
		if err := fs.Append(StoredMsg{Seq: i, Data: make([]byte, 1000)}); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := os.Stat(filepath.Join(dir, "out.log"))
	fs.SaveMeta(Meta{ID: ChannelID{1}, Initiator: true, AckIn: 2900})
	if err := fs.Truncate(2900); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(filepath.Join(dir, "out.log"))
	if after.Size() >= before.Size()/10 {
		t.Fatalf("no compaction: %d -> %d", before.Size(), after.Size())
	}
	fs.Close()
	// Inject a partial header after the durable watermark (Append did not return).
	p := filepath.Join(dir, "out.log")
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write([]byte{0, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	f.Close()
	fs2 := openFS(t, dir)
	m, out, err := fs2.Load()
	if err != nil || m == nil || m.AckIn != 2900 {
		t.Fatal(m, err)
	}
	if len(out) != 100 || out[0].Seq != 2901 || out[99].Seq != 3000 {
		t.Fatalf("recovered %d records (first %v)", len(out), out[0].Seq)
	}
	if err := fs2.Append(StoredMsg{Seq: 3001, Data: []byte("again")}); err != nil {
		t.Fatal(err)
	}
	fs2.Close()
	fs3 := openFS(t, dir)
	_, out, _ = fs3.Load()
	if len(out) != 101 || string(out[100].Data) != "again" {
		t.Fatalf("after re-append: %d", len(out))
	}
	fs3.Close()
	_ = fmt.Sprint
}
