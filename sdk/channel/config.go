package channel

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"
)

// Version of this SDK.
const Version = "v0.2.0-rc1 (TITANIUM)"

// Session is the narrow view of one FK-1 session the channel needs.
// FK1Endpoint produces it from *evagalaxy.Conn; tests use models.
type Session interface {
	Send([]byte) error       // seals into the current epoch; may block during a turn
	Recv() ([]byte, error)   // next CONFIRMED message; released data survives an abort
	Rekey() error            // request a turn; refusals are harmless
	ConfirmedEpochs() uint64 // used ONLY for capacity thresholds, never as delivery evidence
	Err() error
	Close() error // local close discards unreleased inbound data
}

var (
	ErrClosed    = errors.New("channel: closed")
	ErrTimeout   = errors.New("channel: timed out")
	ErrTooLarge  = errors.New("channel: payload exceeds MaxPayload")
	ErrExhausted = errors.New("channel: sequence space exhausted")
	ErrNoDialer  = errors.New("channel: initiator needs Config.Dial")
	ErrViolation = errors.New("channel: peer protocol violation")
	ErrBadConfig = errors.New("channel: invalid configuration")
	ErrIdentity  = errors.New("channel: incarnation mismatch (channel-ID collision or stale state)")
)

// Config parameterises one channel endpoint. Zero values take the defaults
// shown; Validate reports inconsistent settings.
type Config struct {
	ID ChannelID
	// Binding is a caller-provided digest of the local/peer identity, role and configuration.
	// Durable applications should set it to prevent accidental resume under a different peer.
	Binding [32]byte

	// Replacement (initiator).
	NThr              uint64        // start replacement at this many confirmed epochs (3,840)
	NStop             uint64        // never send at or above this (4,094)
	MaxAge            time.Duration // start replacement at this session age (0 = off)
	EstablishAttempts int           // per replacement round (5)
	Backoff           time.Duration // first backoff, doubled per attempt (500 ms)

	// ACK and drain.
	AckInterval time.Duration // cumulative ACK period (200 ms)
	AckWait     time.Duration // tail-ACK budget per drain (31 s; >= TI + tick + L + AckInterval)

	// Flow control and memory bounds. Both endpoints MUST use the same window.
	WindowMsgs  int // max unacknowledged messages per direction (65,536)
	WindowBytes int // max unacknowledged payload bytes per direction (8 MiB; <= FK-1 MaxPendingBytes/4)
	// ACKs advance only when the application has CONSUMED a message (Recv, or
	// Commit with ManualCommit), so a legitimate peer never has more than one
	// window buffered at this endpoint: anything beyond it is a violation.

	// Durability (nil = in-memory). See SEMANTICS.md.
	Store Store
	// ManualCommit: ACKs (and the durable receive checkpoint) advance only on
	// Commit, giving at-least-once delivery across receiver crashes. Without it,
	// a message counts as consumed when Recv returns it.
	ManualCommit bool

	// PeerClose opts in to live bilateral shutdown; both peers must enable it.
	PeerClose bool
	// AutoClose opts in to automatic finalisation after peer-close intent. Both peers
	// must enable it; final control frames are not supported by older peers.
	AutoClose bool

	// Dial establishes one new FK-1 session to the responder (initiator only).
	Dial func() (Session, error)
	// DialContext optionally provides cancellation during establishment. Preferred when set.
	DialContext func(context.Context) (Session, error)
}

func (c Config) withDefaults() Config {
	d := func(v *time.Duration, x time.Duration) {
		if *v == 0 {
			*v = x
		}
	}
	if c.NThr == 0 {
		c.NThr = 3840
	}
	if c.NStop == 0 {
		c.NStop = 4094
	}
	if c.EstablishAttempts == 0 {
		c.EstablishAttempts = 5
	}
	d(&c.Backoff, 500*time.Millisecond)
	d(&c.AckInterval, 200*time.Millisecond)
	d(&c.AckWait, 31*time.Second)
	if c.WindowMsgs == 0 {
		c.WindowMsgs = 65536
	}
	if c.WindowBytes == 0 {
		c.WindowBytes = 8 << 20
	}
	return c
}

// Validate checks a (defaulted) configuration.
func (c Config) Validate() error {
	c = c.withDefaults()
	switch {
	case c.NStop > 4094:
		return fmt.Errorf("%w: NStop must be <= 4,094 (data in epoch 4,096 can never be confirmed)", ErrBadConfig)
	case c.NThr >= c.NStop:
		return fmt.Errorf("%w: NThr must be < NStop", ErrBadConfig)
	case c.EstablishAttempts < 1 || c.EstablishAttempts > 20 || c.Backoff <= 0 || c.AckInterval <= 0 || c.AckWait <= 0 || c.MaxAge < 0:
		return fmt.Errorf("%w: invalid timing or attempt bounds", ErrBadConfig)
	case c.WindowMsgs < 1 || c.WindowBytes < MaxPayload:
		return fmt.Errorf("%w: window must admit at least one maximum-size message", ErrBadConfig)
	case c.WindowBytes > 16<<20:
		return fmt.Errorf("%w: WindowBytes must be <= 16 MiB (FK-1 MaxPendingBytes/4 at defaults) so FK-1 never aborts with RecordBound", ErrBadConfig)
	case c.AutoClose && !c.PeerClose:
		return fmt.Errorf("%w: automatic close requires PeerClose", ErrBadConfig)
	case c.ManualCommit && c.Store == nil:
		return fmt.Errorf("%w: ManualCommit requires a Store", ErrBadConfig)
	}
	return nil
}

// NewChannelID draws a random channel identifier.
func NewChannelID() ChannelID {
	var id ChannelID
	if _, err := rand.Read(id[:]); err != nil {
		panic(err)
	}
	return id
}

// Profile holds the HYPERVELOCITY IV P0-P3 FK-1 settings and matching channel limits.
type Profile struct {
	Name                         string
	TurnInterval, MinTurnSpacing time.Duration
	ConfirmDelay                 time.Duration // negative disables
	MaxAge, AckWait              time.Duration
	MaxPendingBytes              int // FK-1 per-session buffer; 0 = FK-1 default (64 MiB)
}

var (
	P0 = Profile{"P0", 2 * time.Second, 1 * time.Second, 200 * time.Millisecond, 62 * time.Minute, 3 * time.Second, 0}
	P1 = Profile{"P1", 5 * time.Second, 4 * time.Second, 200 * time.Millisecond, 246 * time.Minute, 6 * time.Second, 0}
	P2 = Profile{"P2", 15 * time.Second, 10 * time.Second, 200 * time.Millisecond, 615 * time.Minute, 16 * time.Second, 0}
	P3 = Profile{"P3", 30 * time.Second, 25 * time.Second, -1, 1536 * time.Minute, 31 * time.Second, 256 << 20}
)

// Apply sets the profile's channel-side fields on cfg.
func (p Profile) Apply(cfg *Config) {
	cfg.MaxAge, cfg.AckWait = p.MaxAge, p.AckWait
}
