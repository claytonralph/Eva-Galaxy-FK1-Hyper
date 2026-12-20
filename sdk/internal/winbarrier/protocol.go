// SPDX-License-Identifier: Apache-2.0
// Package winbarrier defines a private test-only Windows durability broker.
package winbarrier

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
)

const RequestSize = 17
const ReplySize = 18
const version byte = 1

var guidPattern = regexp.MustCompile(`(?i)^\\\\\?\\Volume\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}\\$`)
var sidPattern = regexp.MustCompile(`^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+$`)

// PipeName is bound to the actual volume GUID, never a caller-supplied path.
func PipeName(volume string) (string, error) {
	if !guidPattern.MatchString(volume) {
		return "", errors.New("invalid volume GUID")
	}
	return `\\.\pipe\EvaFk1HyperFlush-v1-` + strings.ToLower(volume[11:len(volume)-2]), nil
}
func ValidAccountSID(s string) bool {
	if len(s) > 184 || !sidPattern.MatchString(s) {
		return false
	}
	for _, part := range strings.Split(s, "-")[4:] {
		v, e := strconv.ParseUint(part, 10, 32)
		if e != nil || strconv.FormatUint(v, 10) != part {
			return false
		}
	}
	return true
}

// ServiceSDDL grants the existing exact pipe rights to at most two distinct
// explicit accounts. SYSTEM retains control; no caller can create an instance.
func ServiceSDDL(accounts []string) (string, error) {
	if len(accounts) < 1 || len(accounts) > 2 {
		return "", errors.New("one or two account SIDs required")
	}
	s := "O:SYD:P(A;;FA;;;SY)"
	seen := map[string]bool{}
	for _, account := range accounts {
		if !ValidAccountSID(account) || seen[account] {
			return "", errors.New("invalid or duplicate account SID")
		}
		seen[account] = true
		s += "(A;;0x12018b;;;" + account + ")"
	}
	return s, nil
}
func MakeRequest(nonce [16]byte) [RequestSize]byte {
	var r [RequestSize]byte
	r[0] = version
	copy(r[1:], nonce[:])
	return r
}
func MakeReply(req []byte, flush func() error) ([ReplySize]byte, error) {
	var r [ReplySize]byte
	if len(req) != RequestSize || req[0] != version {
		return r, errors.New("invalid durability request")
	}
	r[0] = version
	copy(r[2:], req[1:])
	if e := flush(); e != nil {
		r[1] = 1
		return r, e
	}
	return r, nil
}
func CheckReply(req [RequestSize]byte, reply []byte) error {
	if len(reply) != ReplySize || reply[0] != version || reply[1] != 0 || string(reply[2:]) != string(req[1:]) {
		return errors.New("durability acknowledgement refused")
	}
	return nil
}
