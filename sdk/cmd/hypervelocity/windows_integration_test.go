//go:build windows && hvwindowsstorage

package main

// Run only in the separate Windows native-candidate kit, with disposable keys.
// The ordinary Windows binary remains fail-closed. No auto-elevation.
import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vtmlabs.local/evachannel/channel"
)

type nativePeer struct {
	cmd    *exec.Cmd
	input  io.WriteCloser
	events chan map[string]any
	done   chan error
	cancel context.CancelFunc
	stderr bytes.Buffer
}

func startNativePeer(t *testing.T, app string, args ...string) *nativePeer {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	p := &nativePeer{cmd: exec.CommandContext(ctx, app, args...), events: make(chan map[string]any, 64), done: make(chan error, 1), cancel: cancel}
	var e error
	p.input, e = p.cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	out, e := p.cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	p.cmd.Stderr = &p.stderr
	if e = p.cmd.Start(); e != nil {
		t.Fatal(e)
	}
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		defer close(p.events)
		s := bufio.NewScanner(out)
		s.Buffer(make([]byte, 4096), 2<<20)
		for s.Scan() {
			var v map[string]any
			if json.Unmarshal(s.Bytes(), &v) != nil {
				break
			}
			select {
			case p.events <- v:
			case <-ctx.Done():
				return
			}
		}
	}()
	// Wait after reading stdout; no early pipe close.
	go func() { <-drained; p.done <- p.cmd.Wait() }()
	t.Cleanup(func() {
		cancel()
		p.input.Close()
		if p.cmd.Process != nil {
			p.cmd.Process.Kill()
		}
		select {
		case <-p.done:
		case <-time.After(2 * time.Second):
		}
	})
	return p
}
func (p *nativePeer) send(t *testing.T, s string) {
	t.Helper()
	if _, e := fmt.Fprintln(p.input, s); e != nil {
		t.Fatal(e)
	}
}
func (p *nativePeer) event(t *testing.T, name string) map[string]any {
	t.Helper()
	tm := time.NewTimer(50 * time.Second)
	defer tm.Stop()
	for {
		select {
		case v, ok := <-p.events:
			if !ok {
				t.Fatal("native event stream ended", name)
			}
			if v["event"] == "error" {
				t.Fatal(v)
			}
			if v["event"] == name {
				return v
			}
		case <-tm.C:
			t.Fatal("native event timeout", name)
		}
	}
}
func (p *nativePeer) exit(t *testing.T) {
	t.Helper()
	select {
	case e := <-p.done:
		if e != nil {
			t.Fatal(e, p.stderr.String())
		}
		p.done <- nil
	case <-time.After(40 * time.Second):
		t.Fatal("native exit timeout")
	}
}
func (p *nativePeer) kill(t *testing.T) {
	t.Helper()
	if e := p.cmd.Process.Kill(); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-p.done:
		if e == nil {
			t.Fatal("unexpected zero exit after forced kill")
		}
		p.done <- e
	case <-time.After(20 * time.Second):
		t.Fatal("kill timeout")
	}
}
func TestWindowsIntegratedCandidate(t *testing.T) {
	root := t.TempDir()
	if e := channel.WindowsCredentialBarrier(root); e != nil {
		t.Skipf("BLOCKED: strict Windows volume flush: %v", e)
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	bin := filepath.Dir(exe)
	app := filepath.Join(bin, "hypervelocity.exe")
	signer := filepath.Join(bin, "eva-signerd.exe")
	audit := filepath.Join(bin, "evchannel-auditscan.exe")
	run := func(t *testing.T, path string, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		b, e := exec.CommandContext(ctx, path, args...).CombinedOutput()
		if e != nil {
			t.Fatalf("%v: %v: %s", args, e, b)
		}
		return strings.TrimSpace(string(b))
	}
	for _, journal := range []bool{false, true} {
		name := "snapshot"
		if journal {
			name = "journal"
		}
		t.Run(name, func(t *testing.T) {
			d := filepath.Join(root, name)
			if e := os.Mkdir(d, 0700); e != nil {
				t.Fatal(e)
			}
			for _, side := range []string{"a", "b"} {
				p := filepath.Join(d, side)
				run(t, app, "init-credential-dir", "-dir", p)
				run(t, app, "init-credential-dir", "-dir", filepath.Join(p, "audit"))
				run(t, app, "keygen", "-name", filepath.Join(p, "identity"), "-unlock", filepath.Join(p, "identity.unlock"), "-new-unlock", "-signer", signer)
				run(t, app, "store-keygen", "-out", filepath.Join(p, "channel.unlock"))
				args := []string{"init-store", "-store", filepath.Join(p, "store"), "-store-key", filepath.Join(p, "channel.unlock")}
				if journal {
					args = append(args, "-journal")
				}
				run(t, app, args...)
				for _, f := range []string{"identity.key", "identity.unlock", "channel.unlock"} {
					if e := channel.WindowsCredentialFile(filepath.Join(p, f)); e != nil {
						t.Fatal(e)
					}
				}
				// Duplicate-key rejection is inside the signer process; never emit the key.
				k, e := channel.WindowsReadCredentialKey(filepath.Join(p, "identity.unlock"))
				if e != nil {
					t.Fatal(e)
				}
				cmd := exec.Command(signer, "hv-key-check", "-unlock-key", filepath.Join(p, "identity.unlock"))
				cmd.Stdin = bytes.NewReader(k)
				e = cmd.Run()
				clear(k)
				if e == nil {
					t.Fatal("duplicate key accepted")
				}
			}
			l, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			addr := l.Addr().String()
			l.Close()
			cid := run(t, app, "channel-id")
			args := func(side, other, mode string) []string {
				p := filepath.Join(d, side)
				a := []string{mode, "-addr", addr, "-channel", cid, "-pub", filepath.Join(p, "identity.pub"), "-key", filepath.Join(p, "identity.key"), "-unlock", filepath.Join(p, "identity.unlock"), "-peer", filepath.Join(d, other, "identity.pub"), "-signer", signer, "-audit", filepath.Join(p, "audit"), "-store", filepath.Join(p, "store"), "-store-key", filepath.Join(p, "channel.unlock"), "-auto-close"}
				if journal {
					a = append(a, "-journal")
				}
				return a
			}
			start := func() (*nativePeer, *nativePeer) {
				b := startNativePeer(t, app, args("b", "a", "listen")...)
				time.Sleep(400 * time.Millisecond)
				a := startNativePeer(t, app, args("a", "b", "connect")...)
				a.event(t, "ready")
				b.event(t, "ready")
				return a, b
			}
			check := func(p *nativePeer, seq int, txt string) {
				m := p.event(t, "message")
				b, e := base64.StdEncoding.DecodeString(fmt.Sprint(m["data"]))
				if e != nil || string(b) != txt || m["seq"] != float64(seq) {
					t.Fatal("message mismatch", m, e)
				}
			}
			a, b := start()
			a.send(t, "send uncommitted-synthetic")
			a.event(t, "queued")
			check(b, 1, "uncommitted-synthetic")
			a.kill(t)
			b.kill(t)
			a, b = start()
			check(b, 1, "uncommitted-synthetic")
			b.send(t, "commit 1")
			b.event(t, "committed")
			a.send(t, "flush")
			a.event(t, "peer_acknowledged")
			b.send(t, "send reverse-synthetic")
			b.event(t, "queued")
			check(a, 1, "reverse-synthetic")
			a.send(t, "prepare-close")
			a.event(t, "close_preparing")
			a.send(t, "commit 1")
			a.event(t, "committed")
			if a.event(t, "close_final")["result"] != channel.FinalReceiptConfirmed || b.event(t, "close_final")["result"] != channel.FinalResponderLocal {
				t.Fatal("incorrect final result")
			}
			a.exit(t)
			b.exit(t)
			for _, side := range []string{"a", "b"} {
				p := filepath.Join(d, side, "audit")
				files, e := filepath.Glob(filepath.Join(p, "signer-audit-*.jsonl"))
				if e != nil || len(files) < 2 {
					t.Fatal("missing audit", e)
				}
				for _, f := range files {
					if e = channel.WindowsCredentialFile(f); e != nil {
						t.Fatal(e)
					}
				}
			}
			t.Log(run(t, audit, "-strict", filepath.Join(d, "a", "audit"), filepath.Join(d, "b", "audit")))
		})
	}
}
