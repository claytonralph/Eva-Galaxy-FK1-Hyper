//go:build linux && fk1integration

package channel

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/umbra-novus-labs/eva-galaxy/evagalaxy"
	"github.com/umbra-novus-labs/eva-galaxy/fk1"
	"vtmlabs.local/evachannel/internal/auditscan"
)

// TestFK1NetworkConfirmationEndurance qualifies the raw native FK-1 transport,
// intentionally not the channel's earlier replacement threshold. It never
// bypasses the native one-second minimum turn spacing or signer register.
// A small explicit smoke target is NOT the exhaustion qualification.
func TestFK1NetworkConfirmationEndurance(t *testing.T) {
	if os.Getenv("EVA_SIGNER_EXECUTABLE") == "" {
		t.Fatal("EVA_SIGNER_EXECUTABLE required")
	}
	target := uint64(4096)
	fullRequested := os.Getenv("EVCH_NETWORK_FULL") == "1"
	if v := os.Getenv("EVCH_NETWORK_SMOKE"); v != "" {
		if fullRequested {
			t.Fatal("select exactly one network test scope")
		}
		n, e := strconv.ParseUint(v, 10, 64)
		if e != nil || n < 1 || n > 16 {
			t.Fatal("invalid smoke target")
		}
		target = n
	} else if !fullRequested {
		t.Skip("explicit EVCH_NETWORK_FULL=1 or EVCH_NETWORK_SMOKE required")
	}
	client, server, a, b := endpoints(t, P0)
	client.defaults()
	server.defaults()
	cs, e := client.signer(fk1.Client)
	if e != nil {
		t.Fatal(e)
	}
	defer cs.Close()
	ss, e := server.signer(fk1.Server)
	if e != nil {
		t.Fatal(e)
	}
	defer ss.Close()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	type accepted struct {
		c   *evagalaxy.Conn
		err error
	}
	ready := make(chan accepted, 1)
	go func() {
		nc, e := ln.Accept()
		if e != nil {
			ready <- accepted{nil, e}
			return
		}
		nc.SetDeadline(time.Now().Add(20 * time.Second))
		c, e := evagalaxy.Server(nc, server.config(ss))
		if e != nil {
			nc.Close()
		} else {
			nc.SetDeadline(time.Time{})
		}
		ready <- accepted{c, e}
	}()
	nc, e := net.DialTimeout("tcp", ln.Addr().String(), 10*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer nc.Close()
	nc.SetDeadline(time.Now().Add(20 * time.Second))
	c, e := evagalaxy.Client(nc, client.config(cs))
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	nc.SetDeadline(time.Time{})
	ac := <-ready
	if ac.err != nil {
		t.Fatal(ac.err)
	}
	s := ac.c
	defer s.Close()
	start := time.Now()
	limit := start.Add(150 * time.Minute)
	if target < 4096 {
		limit = start.Add(40 * time.Second)
	}
	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()
	var ca, sa uint64
	var cErr, sErr error
	var last uint64
	for range ticker.C {
		ca, sa = c.Stats().AuthenticatedEpochs, s.Stats().AuthenticatedEpochs
		cErr, sErr = c.Err(), s.Err()
		if ca > 4096 || sa > 4096 {
			t.Fatalf("accepted beyond native capacity: %d %d", ca, sa)
		}
		if target < 4096 && ca >= target && sa >= target {
			break
		}
		if cErr != nil || sErr != nil {
			if target == 4096 && ca == target && sa == target {
				break
			}
			t.Fatalf("unexpected early terminal error: epochs %d/%d errors %v/%v", ca, sa, cErr, sErr)
		}
		if time.Now().After(limit) {
			t.Fatalf("confirmation deadline: epochs %d/%d", ca, sa)
		}
		if ca/256 > last {
			last = ca / 256
			t.Logf("network confirmations client=%d server=%d elapsed=%v", ca, sa, time.Since(start))
		}
		if e = c.Rekey(); e != nil && !errors.Is(e, evagalaxy.ErrRekeyRate) && c.Err() == nil {
			t.Fatal(e)
		}
	}
	// Let a peer's final capacity refusal settle, then close both signer processes.
	if target == 4096 {
		time.Sleep(500 * time.Millisecond)
		ca, sa = c.Stats().AuthenticatedEpochs, s.Stats().AuthenticatedEpochs
		cErr, sErr = c.Err(), s.Err()
	}
	c.Close()
	s.Close()
	cs.Close()
	ss.Close()
	if e = auditscan.ValidateJournals(a.dir, b.dir); e != nil {
		t.Fatal(e)
	}
	ar, e := auditscan.Scan(a.dir, b.dir)
	if e != nil {
		t.Fatal(e)
	}
	if ar.Files != 2 || ar.LockSigned < int(2*target) || ar.LockConflicts != 0 || ar.Malformed != 0 || len(ar.Equivocations) != 0 || len(ar.SequenceAnomalies) != 0 {
		t.Fatalf("invalid audit: %+v", ar)
	}
	full := target == 4096
	if full && (ca != 4096 || sa != 4096 || ar.LockSigned != 8192 || ar.LockCapacity < 1 || (cErr == nil && sErr == nil)) {
		t.Fatalf("full exhaustion not established: %d/%d %v/%v audit=%+v", ca, sa, cErr, sErr, ar)
	}
	report := map[string]any{"target": target, "full_exhaustion": full, "client_authenticated_epochs": ca, "server_authenticated_epochs": sa, "client_terminal": errorString(cErr), "server_terminal": errorString(sErr), "elapsed_seconds": time.Since(start).Seconds(), "audit": ar, "scope": "native TCP loopback, raw FK-1 signed transport, no application channel replacement"}
	data, e := json.MarshalIndent(report, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	t.Log(string(data))
	if p := os.Getenv("EVCH_NETWORK_OUT"); p != "" {
		if e = os.WriteFile(p, data, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func errorString(e error) string {
	if e == nil {
		return ""
	}
	return e.Error()
}
