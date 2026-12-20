// HYPERVELOCITY experimental native message console. stdout is application data;
// do not redirect it to logs. No identity or store key is generated on connect.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/umbra-novus-labs/eva-galaxy/evagalaxy"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"vtmlabs.local/evachannel/channel"
	"vtmlabs.local/evachannel/internal/privatekey"
)

const version = "1.0.0-experimental-integrated"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "hypervelocity:", err)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("commands: version, channel-id, keygen, fingerprint, store-keygen, init-store, compact-store, listen, connect")
	}
	switch args[0] {
	case "security-mode":
		if len(args) != 1 {
			return errors.New("security-mode takes no arguments")
		}
		fmt.Println(deploymentMode)
		return nil
	case "version":
		fmt.Println(version)
		return nil
	case "channel-id":
		id := channel.NewChannelID()
		fmt.Printf("%x\n", id)
		return nil
	case "init-credential-dir":
		fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
		dir := fs.String("dir", "", "new private credential directory")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *dir == "" || fs.NArg() != 0 {
			return errors.New("-dir required")
		}
		return channel.WindowsCreateCredentialDirectory(*dir)
	case "store-keygen":
		fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
		out := fs.String("out", "", "new raw 32-byte key path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *out == "" || fs.NArg() != 0 {
			return errors.New("-out required")
		}
		if channel.WindowsCredentialCandidate() {
			return channel.WindowsGenerateCredentialKey(*out)
		}
		if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
			return channel.ErrProtectedPlatform
		}
		return evagalaxy.GenerateStorageKey(*out)
	case "keygen":
		if managedWindows {
			return errors.New("managed Windows identity provisioning must run under the separate signer principal using eva-signerd")
		}
		fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
		name := fs.String("name", "", "new identity prefix")
		unlock := fs.String("unlock", "", "independent identity unlock key")
		signer := fs.String("signer", "", "integrated signer executable (default: sibling eva-signerd)")
		create := fs.Bool("new-unlock", false, "generate a new exclusive identity unlock key in the signer")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *name == "" || *unlock == "" || fs.NArg() != 0 {
			return errors.New("-name and -unlock required")
		}
		path, err := resolveSigner(*signer)
		if err != nil {
			return err
		}
		childArgs := []string{"hv-keygen", "-name", *name, "-unlock-key", *unlock}
		if *create {
			childArgs = append(childArgs, "-new-unlock")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, childArgs...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("identity provisioning signer: %w", err)
		}
		return nil
	case "fingerprint":
		fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
		pub := fs.String("pub", "", "public identity path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *pub == "" || fs.NArg() != 0 {
			return errors.New("-pub required")
		}
		ed, pq, err := evagalaxy.LoadPeerKeys(*pub)
		if err != nil {
			return err
		}
		if len(pq) != 1952 {
			return errors.New("hybrid public identity required")
		}
		fmt.Printf("Ed25519 SHA-256 %x\nML-DSA-65 SHA-256 %x\n", sha256.Sum256(ed), sha256.Sum256(pq))
		return nil
	case "init-store":
		fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
		dir := fs.String("store", "", "new store directory")
		key := fs.String("store-key", "", "dedicated raw 32-byte key file")
		journal := fs.Bool("journal", false, "experimental append-only encrypted store (fresh dedicated key)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *dir == "" || *key == "" || fs.NArg() != 0 {
			return errors.New("-store and -store-key required")
		}
		k, err := readKey(*key)
		if err != nil {
			return err
		}
		defer clear(k)
		if *journal {
			s, err := channel.CreateJournalStore(*dir, k, nil)
			if err != nil {
				return err
			}
			return s.Close()
		}
		s, err := channel.CreateProtectedStore(*dir, k)
		if err != nil {
			return err
		}
		return s.Close()
	case "compact-store":
		fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
		dir := fs.String("store", "", "existing journal store directory (offline)")
		key := fs.String("store-key", "", "dedicated raw 32-byte key file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *dir == "" || *key == "" || fs.NArg() != 0 {
			return errors.New("-store and -store-key required")
		}
		k, err := readKey(*key)
		if err != nil {
			return err
		}
		defer clear(k)
		s, err := channel.OpenJournalStore(*dir, k, nil)
		if err != nil {
			return err
		}
		return errors.Join(s.Compact(), s.Close())
	case "connect", "listen":
		return operate(args[0], args[1:])
	default:
		return errors.New("unknown command")
	}
}
func readKey(path string) ([]byte, error) { return privatekey.Read(path) }

// Require an explicit integrated signer or the executable shipped alongside this CLI.
// Never resolve the default signer from PATH or the current working directory.
func resolveSigner(path string) (string, error) {
	if path != "" {
		return filepath.Abs(path)
	}
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	name := "eva-signerd"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(filepath.Dir(self), name), nil
}

// Compare key material inside the signer process, not the application. Pass
// only the already-loaded channel key over stdin, never via argv or environment.
// A legacy or failing signer is rejected; there is no in-process fallback.
func checkSeparateKeys(signer string, storeKey []byte, identityPath string) error {
	if len(storeKey) != 32 {
		return errors.New("invalid channel store key")
	}
	path, err := resolveSigner(signer)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "hv-key-check", "-unlock-key", identityPath)
	cmd.Stdin = bytes.NewReader(storeKey)
	// Do not forward child diagnostics: a malicious or broken signer could
	// print secret data. Only the exit status is used.
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("signer refused key separation check: %w", err)
	}
	return nil
}
func operate(mode string, args []string) error {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	addr := fs.String("addr", "", "TCP address")
	pub := fs.String("pub", "", "local public identity")
	key := fs.String("key", "", "local encrypted private identity")
	unlock := fs.String("unlock", "", "identity unlock key path")
	peer := fs.String("peer", "", "verified peer public identity")
	signer := fs.String("signer", "", "eva-signerd executable path")
	audit := fs.String("audit", "", "existing private audit directory")
	cid := fs.String("channel", "", "shared 32-character hex channel ID")
	profile := fs.String("profile", "P0", "P0, P1, P2 or P3")
	store := fs.String("store", "", "existing protected store directory")
	storeKey := fs.String("store-key", "", "dedicated store key path")
	journal := fs.Bool("journal", false, "open experimental append-only encrypted store")
	memory := fs.Bool("memory", false, "explicitly opt in to non-durable lab mode")
	peerClose := fs.Bool("peer-close", false, "opt-in bilateral shutdown extension; both endpoints must enable")
	autoClose := fs.Bool("auto-close", false, "opt-in automatic finalisation; both endpoints must enable")
	timeout := fs.Duration("timeout", 60*time.Second, "operation timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *addr == "" || *pub == "" || *key == "" || *unlock == "" || *peer == "" || *signer == "" || *audit == "" || *cid == "" || *timeout <= 0 {
		return errors.New("required: -addr -pub -key -unlock -peer -signer -audit -channel; select -store and -store-key or explicit -memory")
	}
	if (*memory && (*store != "" || *storeKey != "" || *journal)) || (!*memory && (*store == "" || *storeKey == "")) {
		return errors.New("select exactly one storage mode")
	}

	var id channel.ChannelID
	b, err := hex.DecodeString(*cid)
	if err != nil || len(b) != 16 {
		return errors.New("invalid channel ID")
	}
	copy(id[:], b)
	if id == (channel.ChannelID{}) {
		return errors.New("zero channel ID")
	}
	profiles := map[string]channel.Profile{"P0": channel.P0, "P1": channel.P1, "P2": channel.P2, "P3": channel.P3}
	p, ok := profiles[*profile]
	if !ok {
		return errors.New("invalid profile")
	}
	ed, pq, err := evagalaxy.LoadPeerKeys(*pub)
	if err != nil {
		return err
	}
	ped, ppq, err := evagalaxy.LoadPeerKeys(*peer)
	if err != nil {
		return err
	}
	if len(pq) != 1952 || len(ppq) != 1952 {
		return errors.New("both identities must have ML-DSA-65 public pins")
	}
	if string(ed) == string(ped) || string(pq) == string(ppq) {
		return errors.New("local and peer identities must be distinct")
	}
	if err := validateEndpointDeployment(*signer, *key, *unlock, *audit, *memory); err != nil {
		return err
	}
	ep := &channel.FK1Endpoint{SignerExecutable: *signer, KeyPath: *key, Unlock: *unlock, AuditDir: *audit, PublicEd: ed, PublicPQ: pq, PeerEd: ped, PeerPQ: ppq, Profile: p, MaxSessions: 2, MaxHandshakes: 2, HandshakeRate: 2}
	h := sha256.New()
	h.Write([]byte("HV-store-binding-v1"))
	h.Write(ed)
	h.Write(pq)
	h.Write(ped)
	h.Write(ppq)
	h.Write([]byte(mode))
	h.Write([]byte(*profile))
	var binding [32]byte
	copy(binding[:], h.Sum(nil))
	cfg := channel.Config{ID: id, Binding: binding, ManualCommit: !*memory, PeerClose: *peerClose || *autoClose, AutoClose: *autoClose}
	p.Apply(&cfg)
	if !*memory {
		k, err := readKey(*storeKey)
		if err != nil {
			return err
		}
		if err = checkSeparateKeys(*signer, k, *unlock); err != nil {
			clear(k)
			return err
		}
		if *journal {
			s, e := channel.OpenJournalStore(*store, k, nil)
			clear(k)
			if e != nil {
				return e
			}
			defer s.Close()
			cfg.Store = s
		} else {
			s, e := channel.OpenProtectedStore(*store, k)
			clear(k)
			if e != nil {
				return e
			}
			defer s.Close()
			cfg.Store = s
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var c *channel.Channel
	if mode == "connect" {
		cfg.DialContext = ep.DialerContext("tcp", *addr)
		c, err = channel.DialContext(ctx, cfg)
	} else {
		ln, e := net.Listen("tcp", *addr)
		if e != nil {
			return e
		}
		defer ln.Close()
		srv := channel.NewServer(channel.ServerConfig{Channel: cfg, MaxChannels: 1, StoreFor: func(got channel.ChannelID) (channel.Store, error) {
			if got != id {
				return nil, channel.ErrIdentity
			}
			return cfg.Store, nil
		}})
		serveDone := make(chan error, 1)
		go func() { serveDone <- ep.ServeManaged(ln, srv); cancel() }()
		defer func() { ln.Close(); <-serveDone }()
		fmt.Fprintln(os.Stderr, "listening", ln.Addr())
		c, err = srv.AcceptContext(ctx)
	}
	if err != nil {
		return err
	}
	defer c.Abort()
	return console(ctx, c, *timeout, *peerClose || *autoClose, *autoClose)
}
func console(ctx context.Context, c *channel.Channel, timeout time.Duration, peerClose, autoClose bool) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	enc := json.NewEncoder(os.Stdout)
	emit := func(v any) error { mu.Lock(); defer mu.Unlock(); return enc.Encode(v) }
	if err := emit(map[string]any{"event": "ready", "version": version}); err != nil {
		return err
	}
	recv := make(chan error, 1)
	go func() {
		for {
			m, e := c.RecvContext(ctx)
			if e != nil {
				recv <- e
				return
			}
			if e = emit(map[string]any{"event": "message", "seq": m.Seq, "data": m.Data}); e != nil {
				recv <- e
				return
			}
		}
	}()
	type input struct {
		line string
		err  error
		end  bool
	}
	lines := make(chan input, 1)
	go func() {
		s := bufio.NewScanner(os.Stdin)
		s.Buffer(make([]byte, 4096), base64.StdEncoding.EncodedLen(channel.MaxPayload)+128)
		for s.Scan() {
			select {
			case lines <- input{line: s.Text()}:
			case <-ctx.Done():
				return
			}
		}
		select {
		case lines <- input{err: s.Err(), end: true}:
		case <-ctx.Done():
		}
	}()
	finish := func() error {
		err := c.WaitPeerFinalContext(ctx)
		if e := emit(map[string]any{"event": "close_final", "result": c.Stats().PeerFinalResult, "local_barriers_complete": err == nil}); e != nil {
			return e
		}
		return err
	}
	var preparing <-chan error
	for {
		select {
		case err := <-preparing:
			preparing = nil
			if autoClose && err == nil {
				return finish()
			}
			if err != nil {
				if e := emit(map[string]any{"event": "error", "error": "prepare-close: " + err.Error()}); e != nil {
					return e
				}
				if c.Err() != nil {
					if autoClose {
						return finish()
					}
					return err
				}
			} else if e := emit(map[string]any{"event": "close_prepared", "peer_coordinated": peerClose}); e != nil {
				return e
			}
		case <-ctx.Done():
			// Signals cancel; explicit close is the graceful outbound barrier.
			return ctx.Err()
		case e := <-recv:
			if autoClose && c.Err() != nil {
				return finish()
			}
			return e
		case in := <-lines:
			if in.end {
				if in.err != nil {
					return in.err
				}
				if autoClose {
					return errors.New("stdin closed before automatic finalisation; endpoint aborted")
				}
				if peerClose && !c.Stats().PeerClosePrepared {
					return errors.New("stdin closed before peer-coordinated preparation; endpoint aborted")
				}
				return c.Close()
			}
			cmd, arg, _ := strings.Cut(in.line, " ")
			op, stop := context.WithTimeout(ctx, timeout)
			var err error
			switch cmd {
			case "send":
				err = c.SendContext(op, []byte(arg))
				if err == nil {
					err = emit(map[string]any{"event": "queued"})
				}
			case "send64", "send-file":
				var payload []byte
				if cmd == "send64" {
					payload, err = decodePayload(arg)
				} else {
					payload, err = readPayloadFile(arg)
				}
				if err == nil {
					err = c.SendContext(op, payload)
				}
				if err == nil {
					err = emit(map[string]any{"event": "queued"})
				}
			case "commit":
				var n uint64
				n, err = strconv.ParseUint(arg, 10, 64)
				if err == nil {
					err = c.Commit(n)
				}
				if err == nil {
					err = emit(map[string]any{"event": "committed", "seq": n})
				}
			case "flush":
				err = c.FlushContext(op)
				if err == nil {
					err = emit(map[string]any{"event": "peer_acknowledged"})
				}
			case "status":
				err = emit(map[string]any{"event": "status", "stats": c.Stats()})
			case "prepare-close":
				if preparing != nil {
					err = errors.New("prepare-close already running")
					break
				}
				if arg != "" {
					err = errors.New("prepare-close accepts no argument")
					break
				}
				if err = c.StopSending(); err != nil {
					break
				}
				done := make(chan error, 1)
				preparing = done
				// Keep processing inbound manual commits while the outbound barrier waits.
				go func() {
					pctx, pcancel := context.WithTimeout(ctx, timeout)
					defer pcancel()
					if autoClose {
						done <- c.FinalisePeerCloseContext(pctx)
					} else if peerClose {
						done <- c.PreparePeerCloseContext(pctx)
					} else {
						done <- c.PrepareCloseContext(pctx)
					}
				}()
				err = emit(map[string]any{"event": "close_preparing"})
			case "close":
				if autoClose {
					err = errors.New("use prepare-close and continue commits; automatic finalisation will disconnect both endpoints")
					break
				}
				if peerClose && !c.Stats().PeerClosePrepared {
					err = errors.New("peer-coordinated preparation incomplete; use prepare-close and continue inbound commits, or abort")
					break
				}
				if preparing != nil {
					err = errors.New("wait for close_prepared or prepare-close error before close")
					break
				}
				stop()
				return c.Close()
			case "abort":
				stop()
				c.Abort()
				return nil
			default:
				err = errors.New("commands: send TEXT, send64 BASE64, send-file PATH, commit SEQ, flush, status, prepare-close, close, abort")
			}
			stop()
			if err != nil {
				if e := emit(map[string]any{"event": "error", "error": err.Error()}); e != nil {
					return e
				}
				if c.Err() != nil {
					return err
				}
			}
		}
	}
}
