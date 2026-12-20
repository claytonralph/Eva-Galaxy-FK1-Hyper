//go:build windows && hvwindowsstorage && hvwindowsbroker

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"vtmlabs.local/evachannel/channel"
)

type managedIdentity struct{ Pub, Key, Unlock, Audit, Bridge string }
type managedFixture struct{ A, B managedIdentity }

// Run only in a disposable VM after independent review and explicit service
// deployment. Two fresh real identities under the distinct signer principal;
// two protected bridge configurations, one ordinary application account.
// No private bytes are read into the application test process.
func TestManagedRealSignerTCP(t *testing.T) {
	fixture := os.Getenv("HV_MANAGED_FIXTURE")
	if fixture == "" {
		t.Fatal("HV_MANAGED_FIXTURE required: no synthetic or direct-signer fallback")
	}
	f, e := os.Open(fixture)
	if e != nil {
		t.Fatal(e)
	}
	var cfg managedFixture
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	e = dec.Decode(&cfg)
	f.Close()
	if e != nil {
		t.Fatal(e)
	}
	if cfg.A.Bridge == cfg.B.Bridge || cfg.A.Pub == cfg.B.Pub || cfg.A.Key == cfg.B.Key || cfg.A.Unlock == cfg.B.Unlock || cfg.A.Audit == cfg.B.Audit {
		t.Fatal("distinct disposable identities and bridge instances required")
	}
	for _, id := range []managedIdentity{cfg.A, cfg.B} {
		if e = validateEndpointDeployment(id.Bridge, id.Key, id.Unlock, id.Audit, false); e != nil {
			t.Fatal(e)
		}
		for _, p := range []string{id.Key, id.Unlock} {
			f, e := os.Open(p)
			if e == nil {
				f.Close()
				t.Fatal("application can open signer-private file")
			}
			if !errors.Is(e, syscall.ERROR_ACCESS_DENIED) {
				t.Fatal("expected explicit access denial, not a missing fixture", e)
			}
		}
		if _, e = os.ReadDir(id.Audit); !errors.Is(e, syscall.ERROR_ACCESS_DENIED) {
			t.Fatal("expected explicit audit access denial", e)
		}
	}
	root := t.TempDir()
	if e = channel.WindowsCredentialBarrier(root); e != nil {
		t.Fatal("real broker barrier failed", e)
	}
	self, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	app := filepath.Join(filepath.Dir(self), "hypervelocity.exe")
	run := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		defer cancel()
		out, e := exec.CommandContext(ctx, app, args...).CombinedOutput()
		if e != nil {
			t.Fatalf("managed CLI %s: %v: %s", args[0], e, out)
		}
		return strings.TrimSpace(string(out))
	}
	if run("security-mode") != deploymentMode {
		t.Fatal("wrong engine mode")
	}
	for _, journal := range []bool{false, true} {
		name := "snapshot"
		if journal {
			name = "journal"
		}
		t.Run(name, func(t *testing.T) {
			ids := []managedIdentity{cfg.A, cfg.B}
			dirs := make([]string, 2)
			for i := range ids {
				p := filepath.Join(root, fmt.Sprintf("%s-%d", name, i))
				dirs[i] = p
				run("init-credential-dir", "-dir", p)
				run("store-keygen", "-out", filepath.Join(p, "channel.unlock"))
				args := []string{"init-store", "-store", filepath.Join(p, "store"), "-store-key", filepath.Join(p, "channel.unlock")}
				if journal {
					args = append(args, "-journal")
				}
				run(args...)
			}
			l, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			addr := l.Addr().String()
			l.Close()
			cid := run("channel-id")
			args := func(i int, mode string) []string {
				id := ids[i]
				p := dirs[i]
				a := []string{mode, "-addr", addr, "-channel", cid, "-pub", id.Pub, "-key", id.Key, "-unlock", id.Unlock, "-peer", ids[1-i].Pub, "-signer", id.Bridge, "-audit", id.Audit, "-store", filepath.Join(p, "store"), "-store-key", filepath.Join(p, "channel.unlock"), "-auto-close"}
				if journal {
					a = append(a, "-journal")
				}
				return a
			}
			start := func() (*nativePeer, *nativePeer) {
				b := startNativePeer(t, app, args(1, "listen")...)
				time.Sleep(400 * time.Millisecond)
				a := startNativePeer(t, app, args(0, "connect")...)
				a.event(t, "ready")
				b.event(t, "ready")
				return a, b
			}
			check := func(p *nativePeer, seq int, txt string) {
				m := p.event(t, "message")
				b, e := base64.StdEncoding.DecodeString(fmt.Sprint(m["data"]))
				if e != nil || string(b) != txt || m["seq"] != float64(seq) {
					t.Fatal("message mismatch", e)
				}
			}
			a, b := start()
			a.send(t, "send real-signer-uncommitted")
			a.event(t, "queued")
			check(b, 1, "real-signer-uncommitted")
			a.kill(t)
			b.kill(t)
			a, b = start()
			check(b, 1, "real-signer-uncommitted")
			b.send(t, "commit 1")
			b.event(t, "committed")
			a.send(t, "flush")
			a.event(t, "peer_acknowledged")
			b.send(t, "send real-signer-reverse")
			b.event(t, "queued")
			check(a, 1, "real-signer-reverse")
			a.send(t, "prepare-close")
			a.event(t, "close_preparing")
			a.send(t, "commit 1")
			a.event(t, "committed")
			if a.event(t, "close_final")["result"] != channel.FinalReceiptConfirmed || b.event(t, "close_final")["result"] != channel.FinalResponderLocal {
				t.Fatal("final receipt mismatch")
			}
			a.exit(t)
			b.exit(t)
			t.Log("PASS real signer transport, protected store redelivery, bilateral close; audit verification separately required")
		})
	}
}
