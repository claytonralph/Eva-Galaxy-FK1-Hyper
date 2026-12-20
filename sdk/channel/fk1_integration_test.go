//go:build fk1integration

package channel

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/umbra-novus-labs/eva-galaxy/evagalaxy"
	"github.com/umbra-novus-labs/eva-galaxy/fk1"
	"vtmlabs.local/evachannel/internal/auditscan"
)

type itID struct {
	id               *evagalaxy.Identity
	key, unlock, dir string
}

func itNewID(t *testing.T) itID {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	key, pub, unlock := filepath.Join(dir, "identity.key"), filepath.Join(dir, "identity.pub"), filepath.Join(dir, "storage.key")
	if err := evagalaxy.GenerateStorageKey(unlock); err != nil {
		t.Fatal(err)
	}
	id, err := evagalaxy.GeneratePQIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := id.SaveProtectedNew(key, pub, unlock); err != nil {
		t.Fatal(err)
	}
	return itID{id, key, unlock, dir}
}

// TCP relay that can sever every live connection (network interruption).
type relay struct {
	mu    sync.Mutex
	conns []net.Conn
}

func (r *relay) start(t *testing.T, target string) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			r.mu.Lock()
			r.conns = append(r.conns, c, s)
			r.mu.Unlock()
			cp := func(a, b net.Conn) {
				buf := make([]byte, 32<<10)
				for {
					n, err := a.Read(buf)
					if n > 0 {
						if _, e := b.Write(buf[:n]); e != nil {
							break
						}
					}
					if err != nil {
						break
					}
				}
				a.Close()
				b.Close()
			}
			go cp(c, s)
			go cp(s, c)
		}
	}()
	return ln.Addr().String()
}

func (r *relay) sever() int {
	r.mu.Lock()
	cs := r.conns
	r.conns = nil
	r.mu.Unlock()
	for _, c := range cs {
		c.Close()
	}
	return len(cs) / 2
}

func childSigners() []int {
	ents, _ := os.ReadDir("/proc")
	me := os.Getpid()
	var out []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			continue
		}
		s := string(b)
		i := strings.LastIndexByte(s, ')')
		if i < 0 || i+2 >= len(s) {
			continue
		}
		f := strings.Fields(s[i+2:])
		if len(f) < 2 {
			continue
		}
		if pp, _ := strconv.Atoi(f[1]); pp == me && strings.Contains(s[:i], "eva-signerd") {
			out = append(out, pid)
		}
	}
	return out
}

func auditDuplicates(dir string) (signed, dups, sessions int) {
	files, _ := filepath.Glob(filepath.Join(dir, "signer-audit-*.jsonl"))
	seen := map[string]int{}
	sids := map[string]bool{}
	for _, f := range files {
		fh, _ := os.Open(f)
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			var e map[string]any
			if json.Unmarshal(sc.Bytes(), &e) == nil && e["family"] == "slock" && e["outcome"] == "signed" {
				k := fmt.Sprint(e["role"], "/", e["session_hash"], "/", e["epoch"])
				seen[k]++
				sids[fmt.Sprint(e["session_hash"])] = true
				signed++
			}
		}
		fh.Close()
	}
	for _, n := range seen {
		if n > 1 {
			dups++
		}
	}
	return signed, dups, len(sids)
}

func rssKiB() int {
	b, _ := os.ReadFile("/proc/self/status")
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "VmRSS:") {
			n, _ := strconv.Atoi(strings.Fields(l)[1])
			return n
		}
	}
	return 0
}

func fdCount() int { e, _ := os.ReadDir("/proc/self/fd"); return len(e) }

func endpoints(t *testing.T, prof Profile) (*FK1Endpoint, *FK1Endpoint, itID, itID) {
	exe := os.Getenv("EVA_SIGNER_EXECUTABLE")
	a, b := itNewID(t), itNewID(t)
	server := &FK1Endpoint{SignerExecutable: exe, KeyPath: b.key, Unlock: b.unlock, AuditDir: b.dir,
		PublicEd: b.id.Public(), PublicPQ: b.id.PQPublic(), PeerEd: a.id.Public(), PeerPQ: a.id.PQPublic(), Profile: prof}
	client := &FK1Endpoint{SignerExecutable: exe, KeyPath: a.key, Unlock: a.unlock, AuditDir: a.dir,
		PublicEd: a.id.Public(), PublicPQ: a.id.PQPublic(), PeerEd: b.id.Public(), PeerPQ: b.id.PQPublic(), Profile: prof}
	return client, server, a, b
}

// TestFK1Soak: real FK-1 v0.3 + eva-signerd, both directions, lab replacement
// threshold, alternating faults (sever all TCP / SIGKILL a signer), optional
// durable stores, and per-minute heap/RSS/goroutine/fd sampling after GC.
func TestFK1Soak(t *testing.T) {
	dur := 4 * time.Minute
	if v := os.Getenv("EVCH_MIN"); v != "" {
		m, err := strconv.ParseFloat(v, 64)
		if err != nil || !(m > 0 && m <= 240) {
			t.Fatal("invalid EVCH_MIN")
		}
		dur = time.Duration(m * float64(time.Minute))
	}
	protected := os.Getenv("EVCH_PROTECTED") == "1"
	durable := protected || os.Getenv("EVCH_DURABLE") == "1"
	prof := P0
	client, server, a, b := endpoints(t, prof)
	base := Config{NThr: 12, AckWait: prof.AckWait + 2*time.Second}
	sc := ServerConfig{Channel: base}
	storeDir := t.TempDir()
	open := func(name string) (Store, error) {
		if protected {
			key := make([]byte, 32)
			if _, err := rand.Read(key); err != nil {
				return nil, err
			}
			defer clear(key)
			s, err := CreateProtectedStore(filepath.Join(storeDir, name), key)
			if err == nil {
				t.Cleanup(func() { s.Close() })
			}
			return s, err
		}
		s, err := OpenFileStore(filepath.Join(storeDir, name))
		if err == nil {
			t.Cleanup(func() { s.Close() })
		}
		return s, err
	}
	if durable {
		sc.Channel.ManualCommit = true
		sc.StoreFor = func(id ChannelID) (Store, error) { return open("resp") }
	}
	srv := NewServer(sc)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(ln, srv)
	rl := &relay{}
	addr := rl.start(t, ln.Addr().String())
	cfg := base
	cfg.ID = NewChannelID()
	cfg.Dial = client.Dialer("tcp", addr)
	if durable {
		fs, err := open("ini")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Store, cfg.ManualCommit = fs, true
	}
	t0 := time.Now()
	ini, err := Dial(cfg)
	if err != nil {
		t.Fatal(err)
	}
	firstEst := time.Since(t0)
	resp := srv.Accept()
	t0 = time.Now() // measure established bidirectional workload, not handshake

	var wg, receivers sync.WaitGroup
	recvCtx, cancelRecv := context.WithCancel(context.Background())
	defer cancelRecv()
	stop := make(chan struct{})
	var sentI, sentR uint64
	sender := func(c *Channel, n *uint64) {
		defer wg.Done()
		for i := uint64(1); ; i++ {
			select {
			case <-stop:
				*n = i - 1
				return
			default:
			}
			p := make([]byte, 64)
			binary.BigEndian.PutUint64(p, i)
			if err := c.Send(p); err != nil {
				t.Errorf("send: %v", err)
				*n = i - 1
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	var gotI, gotR uint64
	var recvErr error
	var rmu sync.Mutex
	receiver := func(c *Channel, got *uint64) {
		defer receivers.Done()
		for {
			m, err := c.RecvContext(recvCtx)
			if err != nil {
				return
			}
			if len(m.Data) != 64 {
				t.Errorf("unexpected message length: %d", len(m.Data))
				return
			}
			v := binary.BigEndian.Uint64(m.Data)
			rmu.Lock()
			if v != *got+1 && recvErr == nil {
				recvErr = fmt.Errorf("order/exactly-once violated: got %d after %d", v, *got)
			}
			*got = v
			rmu.Unlock()
			if durable {
				if err := c.Commit(m.Seq); err != nil {
					t.Errorf("commit: %v", err)
					return
				}
			}
		}
	}
	receivers.Add(2)
	go receiver(resp, &gotR)
	go receiver(ini, &gotI)
	wg.Add(2)
	go sender(ini, &sentI)
	go sender(resp, &sentR)

	type sample struct {
		Min                                       float64
		HeapKiB, RSSKiB, Goroutines, FDs, Signers int
		Sessions                                  uint64
	}
	var samples []sample
	take := func() {
		runtime.GC()
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		samples = append(samples, sample{time.Since(t0).Minutes(), int(ms.HeapAlloc >> 10), rssKiB(), runtime.NumGoroutine(), fdCount(), len(childSigners()), ini.Stats().Sessions})
	}
	take()
	var faults []string
	var tcpFaults, signerFaults int
	maxProcs := 0
	tk := time.NewTicker(5 * time.Second)
	next := time.Now().Add(25 * time.Second)
	lastSample := time.Now()
	k := 0
	for time.Since(t0) < dur {
		<-tk.C
		if n := len(childSigners()); n > maxProcs {
			maxProcs = n
		}
		if time.Since(lastSample) >= time.Minute {
			take()
			lastSample = time.Now()
		}
		if time.Now().After(next) {
			k++
			if k%2 == 1 {
				if n := rl.sever(); n > 0 {
					tcpFaults++
					faults = append(faults, fmt.Sprintf("t=%.0fs sever %d", time.Since(t0).Seconds(), n))
				}
			} else if ps := childSigners(); len(ps) > 0 {
				if err := syscall.Kill(ps[k%len(ps)], syscall.SIGKILL); err == nil {
					signerFaults++
					faults = append(faults, fmt.Sprintf("t=%.0fs SIGKILL %d", time.Since(t0).Seconds(), ps[k%len(ps)]))
				}
			}
			next = time.Now().Add(25 * time.Second)
		}
	}
	tk.Stop()
	activeDuration := time.Since(t0)
	close(stop)
	wg.Wait()
	if err := ini.Flush(60 * time.Second); err != nil {
		t.Errorf("initiator flush: %v", err)
	}
	if err := resp.Flush(60 * time.Second); err != nil {
		t.Errorf("responder flush: %v", err)
	}
	time.Sleep(time.Second)
	si, sr := ini.Stats(), resp.Stats()
	if err := ini.Close(); err != nil {
		t.Errorf("initiator close: %v", err)
	}
	if err := resp.Close(); err != nil {
		t.Errorf("responder close: %v", err)
	}
	cancelRecv()
	receivers.Wait()
	ln.Close()
	time.Sleep(2 * time.Second)
	take()
	left := len(childSigners())
	aS, aD, aN := auditDuplicates(a.dir)
	bS, bD, bN := auditDuplicates(b.dir)
	// heap slope over the second half of the run (KiB per hour), excluding the post-close sample
	var slope float64
	if n := len(samples) - 1; n >= 6 {
		xs, ys := []float64{}, []float64{}
		for _, s := range samples[n/2 : n] {
			xs, ys = append(xs, s.Min/60), append(ys, float64(s.HeapKiB))
		}
		var mx, my float64
		for i := range xs {
			mx, my = mx+xs[i], my+ys[i]
		}
		mx, my = mx/float64(len(xs)), my/float64(len(ys))
		var num, den float64
		for i := range xs {
			num += (xs[i] - mx) * (ys[i] - my)
			den += (xs[i] - mx) * (xs[i] - mx)
		}
		slope = num / den
	}
	acc, rr, rc, rs, hf := server.Admission()
	rmu.Lock()
	res := map[string]any{"durable": durable, "protected": protected, "minutes": time.Since(t0).Minutes(), "active_minutes": activeDuration.Minutes(), "first_establish_ms": float64(firstEst.Microseconds()) / 1000,
		"initiator_sent": sentI, "responder_delivered_in_order": gotR, "responder_sent": sentR, "initiator_delivered_in_order": gotI,
		"order_error": fmt.Sprint(recvErr), "initiator": si, "responder": sr, "faults": len(faults), "tcp_faults": tcpFaults, "signer_faults": signerFaults, "fault_log": faults, "max_signer_processes": maxProcs,
		"signer_processes_after_close": left, "heap_slope_kib_per_hour_second_half": slope, "samples": samples,
		"server_admission": map[string]uint64{"accepted": acc, "refused_rate": rr, "refused_concurrency": rc, "refused_sessions": rs, "handshake_failed": hf},
		"server_attach":    srv.Stats(),
		"audit_client":     map[string]int{"slock_signed": aS, "duplicate_pairs": aD, "sessions": aN},
		"audit_server":     map[string]int{"slock_signed": bS, "duplicate_pairs": bD, "sessions": bN}}
	rmu.Unlock()
	js, err := json.MarshalIndent(res, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if out := os.Getenv("EVCH_OUT"); out != "" {
		if err := os.WriteFile(out, js, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%s", js)
	if recvErr != nil || gotR != sentI || gotI != sentR || aD != 0 || bD != 0 || left != 0 || si.Violations != 0 || sr.Violations != 0 || si.Unacked != 0 || sr.Unacked != 0 || activeDuration < dur || sentI == 0 || sentR == 0 || (dur >= time.Minute && (tcpFaults == 0 || signerFaults == 0)) {
		t.Fatalf("soak failed")
	}
}

// TestFK1Admission: unauthenticated connection floods are bounded BEFORE any
// signer is spawned, half-open handshakes die at the deadline, and a legitimate
// client still gets through afterwards.
func TestFK1Admission(t *testing.T) {
	client, server, _, _ := endpoints(t, P0)
	server.MaxHandshakes, server.HandshakeRate, server.HandshakeTimeout = 4, 5, 2*time.Second
	srv := NewServer(ServerConfig{Channel: Config{}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go server.Serve(ln, srv)
	var conns []net.Conn
	for i := 0; i < 60; i++ { // slowloris: connect and send nothing
		c, err := net.Dial("tcp", ln.Addr().String())
		if err == nil {
			conns = append(conns, c)
		}
	}
	time.Sleep(800 * time.Millisecond)
	during := len(childSigners())
	time.Sleep(3 * time.Second) // handshake deadline passes
	after := len(childSigners())
	for _, c := range conns {
		c.Close()
	}
	acc, rr, rc, rs, hf := server.Admission()
	time.Sleep(time.Second) // rate tokens refill
	cfg := Config{ID: NewChannelID(), Dial: client.Dialer("tcp", ln.Addr().String())}
	ini, err := Dial(cfg)
	legit := err == nil
	if legit {
		ini.Abort()
	}
	res := map[string]any{"flood_connections": len(conns), "signers_during_flood": during, "signers_after_deadline": after,
		"accepted": acc, "refused_rate": rr, "refused_concurrency": rc, "refused_sessions": rs, "handshake_failed": hf, "legitimate_client_after_flood": legit}
	js, _ := json.MarshalIndent(res, "", " ")
	if out := os.Getenv("EVCH_ADMISSION_OUT"); out != "" {
		os.WriteFile(out, js, 0644)
	}
	t.Logf("%s", js)
	if during > server.MaxHandshakes || after != 0 || !legit || rr+rc < 50 {
		t.Fatalf("admission control failed")
	}
}

// TestAuditScanRealJournals: the PO-IM4 detector on REAL eva-signerd journals.
// Reproduces the HV-III demonstration (a restarted signer process re-signs a
// spent (SID, epoch)) and checks the scanner flags it, and stays silent on an
// honest journal.
func TestAuditScanRealJournals(t *testing.T) {
	exe := os.Getenv("EVA_SIGNER_EXECUTABLE")
	a := itNewID(t)
	start := func() *evagalaxy.LockSignerClient {
		c, err := evagalaxy.StartProtectedSignerClient(exe, a.key, a.unlock, false, fk1.Client, a.id.Public(), a.id.PQPublic(), 3*time.Second, a.dir)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	var sid [32]byte
	copy(sid[:], "synthetic-session-identifier-001")
	req := func(e uint64, tr byte) evagalaxy.LockRequest {
		r := evagalaxy.LockRequest{Role: fk1.Client, Session: sid, Epoch: e}
		r.Transcript[0] = tr
		return r
	}
	c1 := start()
	for e := uint64(0); e < 5; e++ {
		if _, err := c1.SignLock(context.Background(), req(e, 'A')); err != nil {
			t.Fatal(err)
		}
	}
	c1.Close()
	clean, err := auditscan.Scan(a.dir)
	if err != nil || len(clean.Equivocations) != 0 || clean.LockSigned != 5 {
		t.Fatalf("honest journal: %+v %v", clean, err)
	}
	c2 := start() // forbidden in a live session; done here on a synthetic SID to test detection
	if _, err := c2.SignLock(context.Background(), req(3, 'B')); err != nil {
		t.Fatal(err)
	}
	c2.Close()
	r, err := auditscan.Scan(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	js, _ := json.MarshalIndent(r, "", " ")
	if out := os.Getenv("EVCH_AUDITSCAN_OUT"); out != "" {
		os.WriteFile(out, js, 0644)
	}
	t.Logf("%s", js)
	if len(r.Equivocations) != 1 || r.Equivocations[0].Epoch != 3 || r.Equivocations[0].Signatures != 2 {
		t.Fatalf("equivocation not detected")
	}
}

// This is a real native signer register endurance test, not a network epoch test.
func TestNativeSignerCapacity4096(t *testing.T) {
	exe := os.Getenv("EVA_SIGNER_EXECUTABLE")
	if exe == "" {
		t.Fatal("EVA_SIGNER_EXECUTABLE required")
	}
	a := itNewID(t)
	c, err := evagalaxy.StartProtectedSignerClient(exe, a.key, a.unlock, false, fk1.Client, a.id.Public(), a.id.PQPublic(), 3*time.Second, a.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := evagalaxy.LockRequest{Role: fk1.Client}
	if _, err = rand.Read(r.Session[:]); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := uint64(0); i < 4096; i++ {
		r.Epoch = i
		binary.BigEndian.PutUint64(r.Transcript[:8], i)
		sig, e := c.SignLock(context.Background(), r)
		if e != nil || !evagalaxy.VerifyLockSignature(a.id.Public(), a.id.PQPublic(), r, sig) {
			t.Fatalf("signature %d: %v", i, e)
		}
	}
	r.Epoch = 4096
	if _, err = c.SignLock(context.Background(), r); !errors.Is(err, evagalaxy.ErrLockSignerCapacity) {
		t.Fatalf("capacity not enforced: %v", err)
	}
	c.Close()
	report, err := auditscan.Scan(a.dir)
	if err != nil {
		t.Fatal(err)
	}
	if report.LockSigned != 4096 || report.LockCapacity != 1 || report.Malformed != 0 || len(report.Equivocations) != 0 || len(report.SequenceAnomalies) != 0 {
		t.Fatalf("audit: %+v", report)
	}
	t.Logf("4096 real verified LOCK signatures, 1 capacity refusal; elapsed %v; audit %+v", time.Since(start), report)
}

// A real idle TCP handshake must not keep the managed listener or its signer alive.
func TestFK1ManagedListenerShutdown(t *testing.T) {
	_, server, _, _ := endpoints(t, P0)
	server.HandshakeTimeout = 30 * time.Second
	srv := NewServer(ServerConfig{Channel: Config{}})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() { done <- server.ServeManaged(ln, srv) }()
	nc, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	deadline := time.Now().Add(5 * time.Second)
	for server.reserved.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if server.reserved.Load() != 1 {
		t.Fatal("handshake not admitted")
	}
	ln.Close()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("managed listener shutdown hung")
	}
	if server.reserved.Load() != 0 || server.LiveSessions() != 0 {
		t.Fatal("reserved signer or session leaked")
	}
	if len(childSigners()) != 0 {
		t.Fatal("child signer leaked")
	}
	if _, err := srv.AcceptContext(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

// A real TCP peer that accepts but never replies must not keep an outbound
// handshake or its native signer alive after initial connection cancellation.
func TestFK1CancelOutboundHandshake(t *testing.T) {
	client, _, _, _ := endpoints(t, P0)
	client.HandshakeTimeout = 30 * time.Second
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		nc, e := ln.Accept()
		if e == nil {
			accepted <- nc
		}
	}()
	cfg := Config{ID: NewChannelID(), DialContext: client.DialerContext("tcp", ln.Addr().String())}
	P0.Apply(&cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		c, e := DialContext(ctx, cfg)
		if c != nil {
			c.Abort()
		}
		done <- e
	}()
	select {
	case nc := <-accepted:
		defer nc.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("TCP not accepted")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(childSigners()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(childSigners()) == 0 {
		t.Fatal("signer never started")
	}
	cancel()
	select {
	case e := <-done:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("outbound handshake did not cancel")
	}
	if client.reserved.Load() != 0 || client.LiveSessions() != 0 || len(childSigners()) != 0 {
		t.Fatal("outbound signer or session leaked")
	}
}
