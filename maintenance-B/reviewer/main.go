// Standalone read-only reviewer of previously exported laboratory observations.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
)

const context = "EVA ECHO-R local confirmed observation lab v1"
const limit = 2 << 20

type observation struct {
	Count   uint64 `json:"confirmed_epochs"`
	Session string `json:"session_digest"`
	Digest  string `json:"transcript_digest"`
}
type receipt struct {
	Role        string      `json:"role"`
	Observation observation `json:"observation"`
	Ed          []byte      `json:"ed25519_signature"`
	PQ          []byte      `json:"mldsa65_signature"`
}
type pin struct {
	Role string `json:"role"`
	Ed   []byte `json:"ed25519_public"`
	PQ   []byte `json:"mldsa65_public"`
}
type checkpoint struct {
	Count   uint64 `json:"confirmed_epochs"`
	Verdict string `json:"verdict"`
}
type report struct {
	Format             string       `json:"format"`
	PinsSHA256         string       `json:"pins_sha256"`
	ObservationsSHA256 string       `json:"observations_sha256"`
	Session            string       `json:"session_digest,omitempty"`
	VerifiedSignatures int          `json:"verified_signatures"`
	Checkpoints        []checkpoint `json:"checkpoints"`
	Agreement          int          `json:"agreement"`
	Incomplete         int          `json:"incomplete"`
	Conflict           int          `json:"conflict"`
	Limitation         string       `json:"limitation"`
}

func readFile(path string) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil {
		return nil, e
	}
	if len(b) > limit {
		return nil, errors.New("laboratory input exceeds limit")
	}
	return b, nil
}
func decode(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	if e := d.Decode(new(any)); e != io.EOF {
		return errors.New("extra JSON content")
	}
	return nil
}
func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func validHex(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func review(p, r []byte) (report, error) {
	out := report{Format: "ECHO-R-confirmed-observation-lab-review-v1", PinsSHA256: digest(p), ObservationsSHA256: digest(r), Checkpoints: []checkpoint{}, Limitation: "Verified laboratory assertions only; no external identity ownership, epoch origin, absolute time, completeness or attribution established."}
	var pins []pin
	var rs []receipt
	if e := decode(p, &pins); e != nil {
		return out, e
	}
	if e := decode(r, &rs); e != nil {
		return out, e
	}
	if len(pins) != 2 || len(rs) > 256 {
		return out, errors.New("invalid laboratory collection size")
	}
	type public struct {
		ed ed25519.PublicKey
		pq *mldsa.PublicKey
	}
	keys := map[string]public{}
	for _, k := range pins {
		if (k.Role != "client" && k.Role != "server") || len(k.Ed) != ed25519.PublicKeySize || len(k.PQ) != 1952 {
			return out, errors.New("invalid public pin")
		}
		if _, ok := keys[k.Role]; ok {
			return out, errors.New("duplicate role pin")
		}
		pk, e := mldsa.NewPublicKey(mldsa.MLDSA65(), k.PQ)
		if e != nil {
			return out, e
		}
		keys[k.Role] = public{k.Ed, pk}
	}
	if bytes.Equal(pins[0].Ed, pins[1].Ed) || bytes.Equal(pins[0].PQ, pins[1].PQ) {
		return out, errors.New("sample roles require distinct keys")
	}
	groups := map[uint64]map[string]string{}
	for _, v := range rs {
		k, ok := keys[v.Role]
		o := v.Observation
		if !ok || o.Count == 0 || !validHex(o.Session) || !validHex(o.Digest) || len(v.Ed) != 64 || len(v.PQ) != 3309 {
			return out, errors.New("invalid observation fields")
		}
		if out.Session == "" {
			out.Session = o.Session
		}
		if o.Session != out.Session {
			return out, errors.New("one session per review")
		}
		// Reproduce the existing laboratory statement, not a new receipt protocol.
		var msg bytes.Buffer
		msg.WriteString(context)
		msg.WriteByte(0)
		msg.WriteString(v.Role)
		msg.WriteByte(0)
		binary.Write(&msg, binary.BigEndian, o.Count)
		msg.WriteString(o.Session)
		msg.WriteString(o.Digest)
		if !ed25519.Verify(k.ed, msg.Bytes(), v.Ed) || mldsa.Verify(k.pq, msg.Bytes(), v.PQ, &mldsa.Options{Context: context}) != nil {
			return out, errors.New("observation signature verification failed")
		}
		if groups[o.Count] == nil {
			groups[o.Count] = map[string]string{}
		}
		if _, exists := groups[o.Count][v.Role]; exists {
			return out, errors.New("duplicate role/checkpoint not supported in this laboratory reviewer")
		}
		groups[o.Count][v.Role] = o.Digest
		out.VerifiedSignatures += 2
	}
	counts := make([]uint64, 0, len(groups))
	for n := range groups {
		counts = append(counts, n)
	}
	sort.Slice(counts, func(i, j int) bool { return counts[i] < counts[j] })
	for _, n := range counts {
		g := groups[n]
		s := "INCOMPLETE"
		if len(g) == 2 {
			if g["client"] == g["server"] {
				s = "AGREEMENT"
				out.Agreement++
			} else {
				s = "CONFLICT"
				out.Conflict++
			}
		} else {
			out.Incomplete++
		}
		out.Checkpoints = append(out.Checkpoints, checkpoint{n, s})
	}
	return out, nil
}
func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "Usage: echo-review <trusted-sample-pins.json> <confirmed-observations.json>")
		os.Exit(2)
	}
	p, e := readFile(os.Args[1])
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	r, e := readFile(os.Args[2])
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	v, e := review(p, r)
	if e != nil {
		fmt.Fprintln(os.Stderr, "INVALID:", e)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if e = enc.Encode(v); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
