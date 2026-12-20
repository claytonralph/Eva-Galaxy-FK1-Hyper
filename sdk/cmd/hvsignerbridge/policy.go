// SPDX-License-Identifier: Apache-2.0
// Private experimental signer transport; does not change FK-1.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"vtmlabs.local/evachannel/internal/winbarrier"
)

const (
	modeCheck   byte = 1
	modeClient  byte = 2
	modeServer  byte = 3
	frameData   byte = 1
	frameEOF    byte = 2
	frameStatus byte = 3
	maxFrame         = 16384
	slots            = 4
)

type config struct {
	Instance  string `json:"instance"`
	AppSID    string `json:"app_sid"`
	SignerSID string `json:"signer_sid"`
	Binary    string `json:"binary"`
	Key       string `json:"key"`
	Unlock    string `json:"unlock"`
	Audit     string `json:"audit"`
}

var instancePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func (c config) validatePrincipals() error {
	if !instancePattern.MatchString(c.Instance) || !winbarrier.ValidAccountSID(c.AppSID) || !winbarrier.ValidAccountSID(c.SignerSID) || c.AppSID == c.SignerSID {
		return errors.New("invalid instance or distinct account SIDs required")
	}
	return nil
}
func (c config) args(mode byte) ([]string, error) {
	switch mode {
	case modeCheck:
		return []string{"hv-key-check", "-unlock-key", c.Unlock}, nil
	case modeClient, modeServer:
		role := "client"
		if mode == modeServer {
			role = "server"
		}
		return []string{"-key", c.Key, "-unlock-key", c.Unlock, "-role", role, "-audit-dir", c.Audit}, nil
	default:
		return nil, errors.New("operation refused")
	}
}
func (c config) mode(args []string) (byte, error) {
	for _, mode := range []byte{modeCheck, modeClient, modeServer} {
		a, _ := c.args(mode)
		if slices.Equal(a, args) {
			return mode, nil
		}
	}
	return 0, errors.New("only exact configured key-check or typed signer arguments permitted")
}
func (c config) pipe(slot int) string {
	return fmt.Sprintf(`\\.\pipe\EvaFk1HyperSigner-v1-%s-%d`, c.Instance, slot)
}
func (c config) sddl() (string, error) {
	if e := c.validatePrincipals(); e != nil {
		return "", e
	}
	return "O:" + c.SignerSID + "D:P(A;;FA;;;" + c.SignerSID + ")(A;;0x12018b;;;" + c.AppSID + ")", nil
}

// Explicit framing provides half-close over a duplex named pipe. The receiver
// never allocates an attacker-selected unbounded length.
func frame(w io.Writer, kind byte, p []byte) error {
	if e := validFrame(kind, len(p)); e != nil {
		return e
	}
	b := make([]byte, 5+len(p))
	b[0] = kind
	binary.BigEndian.PutUint32(b[1:5], uint32(len(p)))
	copy(b[5:], p)
	n, e := w.Write(b)
	if e == nil && n != len(b) {
		e = io.ErrShortWrite
	}
	return e
}
func validFrame(kind byte, n int) error {
	if (kind == frameData && n > 0 && n <= maxFrame) || (kind == frameEOF && n == 0) || (kind == frameStatus && n == 1) {
		return nil
	}
	return errors.New("invalid signer transport frame")
}
func readFrame(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, e := io.ReadFull(r, h[:]); e != nil {
		return 0, nil, e
	}
	n := uint64(binary.BigEndian.Uint32(h[1:]))
	if n > maxFrame {
		return 0, nil, errors.New("oversized signer transport frame")
	}
	if e := validFrame(h[0], int(n)); e != nil {
		return 0, nil, e
	}
	b := make([]byte, int(n))
	_, e := io.ReadFull(r, b)
	return h[0], b, e
}
func sendStream(w io.Writer, r io.Reader) error {
	b := make([]byte, maxFrame)
	for {
		n, e := r.Read(b)
		if n > 0 {
			if x := frame(w, frameData, b[:n]); x != nil {
				return x
			}
		}
		if e != nil {
			if e == io.EOF {
				return nil
			}
			return e
		}
	}
}
