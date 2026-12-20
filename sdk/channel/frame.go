// Package channel is the EVA-GALAXY experimental channel SDK (v0.2.0-rc1,
// "TITANIUM"): continuous, ordered delivery carried by a sequence of
// independent, UNCHANGED FK-1 v0.3 sessions, replaced make-before-break.
//
// Security position (read SECURITY.md):
//   - The wire layer adds no cryptography. Every frame travels inside one FK-1
//     session authenticated on its own (TLS 1.3, E0, five hybrid signatures per
//     renewal, LOCK-S, MV-ID pins). Independent sessions are NOT one
//     cryptographically continuous epoch chain; sequence numbers are delivery
//     accounting between two already-authenticated endpoints.
//   - Peer ACKs are authenticated assertions of consumption, never inferred from
//     FK-1 confirmation counters.
//   - Conditional semantics: ordered deduplicated delivery for honest live endpoints
//     under eventual progress; with intact durable Store and manual commit,
//     at-least-once in-order across recoverable process crashes
//     (see SEMANTICS.md). Nothing stronger is claimed.
//
// Status: experimental release candidate for VTM Labs. Not independently reviewed.
package channel

import (
	"encoding/binary"
	"errors"
)

// Wire format, version 2 (one frame per FK-1 message):
//
//	[0]     version = 2
//	[1]     type: 1 HELLO, 2 DATA, 3 ACK
//	[2:18]  channel ID
//	[18:26] uint64: DATA sequence (>= 1) | ACK cumulative sequence | HELLO session ordinal (>= 1)
//	[26:]   DATA payload (<= MaxPayload) | HELLO: 16-byte channel incarnation | ACK: empty
const (
	frameVersion     = 2
	typeHello        = 1
	typeData         = 2
	typeAck          = 3
	typeCloseIntent  = 4
	typeCloseReady   = 5
	typeCloseFinish  = 6
	typeCloseReceipt = 7
	headerLen        = 26

	// MaxPayload keeps every frame within FK-1's MaxMessageSize (1 MiB).
	MaxPayload = 1<<20 - headerLen
)

// ChannelID names one logical channel. Initiators should draw it at random
// (NewChannelID); a collision is detected via the incarnation (see Server).
type ChannelID [16]byte

// Incarnation distinguishes channel lifetimes that reuse a ChannelID.
type Incarnation [16]byte

var (
	errFrame     = errors.New("channel: malformed frame")
	errFrameSize = errors.New("channel: frame exceeds MaxPayload")
)

type frame struct {
	typ     byte
	ch      ChannelID
	n       uint64
	inc     Incarnation
	payload []byte
}

func encode(typ byte, ch ChannelID, n uint64, payload []byte) []byte {
	b := make([]byte, headerLen+len(payload))
	b[0], b[1] = frameVersion, typ
	copy(b[2:18], ch[:])
	binary.BigEndian.PutUint64(b[18:26], n)
	copy(b[26:], payload)
	return b
}

// decode validates structure and boundaries; semantic checks (windows, ACK
// validity, ordinals) are done by the channel.
func decode(b []byte) (frame, error) {
	if len(b) < headerLen || b[0] != frameVersion {
		return frame{}, errFrame
	}
	var f frame
	f.typ = b[1]
	copy(f.ch[:], b[2:18])
	f.n = binary.BigEndian.Uint64(b[18:26])
	body := b[headerLen:]
	switch f.typ {
	case typeHello:
		if len(body) != 16 || f.n == 0 {
			return frame{}, errFrame
		}
		copy(f.inc[:], body)
	case typeData:
		if f.n == 0 {
			return frame{}, errFrame
		}
		if len(body) > MaxPayload {
			return frame{}, errFrameSize
		}
		f.payload = append([]byte(nil), body...)
	case typeAck, typeCloseIntent:
		if len(body) != 0 {
			return frame{}, errFrame
		}
	case typeCloseReady, typeCloseFinish, typeCloseReceipt:
		if len(body) != 8 {
			return frame{}, errFrame
		}
		f.payload = append([]byte(nil), body...)
	default:
		return frame{}, errFrame
	}
	return f, nil
}
