// Package auditscan detects LOCK-S equivocation evidence in eva-signerd audit
// journals. Detection only; see cmd/evchannel-auditscan.
package auditscan

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

type entry struct {
	Time        string  `json:"time"`
	Sequence    uint64  `json:"sequence"`
	Family      string  `json:"family"`
	SessionHash string  `json:"session_hash"`
	Epoch       *uint64 `json:"epoch"`
	Role        string  `json:"role"`
	Outcome     string  `json:"outcome"`
}

// Evidence is one (role, session, epoch) confirmed more than once.
type Evidence struct {
	Role, SessionHash string
	Epoch             uint64
	Signatures        int
	Where             []string // file:sequence of each signed entry
}

// Report summarises a scan.
type Report struct {
	Files, Entries, Malformed     int
	LockSigned, LockConflicts     int
	LockCapacity                  int
	Sessions                      int
	MaxEpochsPerSession           int
	SequenceAnomalies             []string // non-increasing sequence within one journal (truncation/rollback hint)
	Equivocations                 []Evidence
}

// Scan reads every signer-audit-*.jsonl below the given directories.
func Scan(dirs ...string) (*Report, error) {
	r := &Report{}
	type key struct {
		role, sh string
		ep       uint64
	}
	signed := map[key][]string{}
	perSession := map[string]int{}
	for _, d := range dirs {
		files, err := filepath.Glob(filepath.Join(d, "signer-audit-*.jsonl"))
		if err != nil {
			return nil, err
		}
		sort.Strings(files)
		for _, f := range files {
			fh, err := os.Open(f)
			if err != nil {
				return nil, err
			}
			r.Files++
			sc := bufio.NewScanner(fh)
			sc.Buffer(make([]byte, 64<<10), 1<<20)
			var lastSeq uint64
			first := true
			for sc.Scan() {
				var e entry
				if json.Unmarshal(sc.Bytes(), &e) != nil {
					r.Malformed++
					continue
				}
				r.Entries++
				if !first && e.Sequence <= lastSeq {
					r.SequenceAnomalies = append(r.SequenceAnomalies, fmt.Sprintf("%s: sequence %d after %d", filepath.Base(f), e.Sequence, lastSeq))
				}
				first, lastSeq = false, e.Sequence
				if e.Family != "slock" || e.Epoch == nil {
					continue
				}
				switch e.Outcome {
				case "signed":
					r.LockSigned++
					k := key{e.Role, e.SessionHash, *e.Epoch}
					signed[k] = append(signed[k], fmt.Sprintf("%s:%d", filepath.Base(f), e.Sequence))
					perSession[e.Role+"/"+e.SessionHash]++
				case "conflict":
					r.LockConflicts++
				case "capacity":
					r.LockCapacity++
				}
			}
			fh.Close()
			if err := sc.Err(); err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
		}
	}
	for k, w := range signed {
		if len(w) > 1 {
			r.Equivocations = append(r.Equivocations, Evidence{k.role, k.sh, k.ep, len(w), w})
		}
	}
	sort.Slice(r.Equivocations, func(i, j int) bool { return r.Equivocations[i].SessionHash < r.Equivocations[j].SessionHash })
	r.Sessions = len(perSession)
	for _, n := range perSession {
		r.MaxEpochsPerSession = max(r.MaxEpochsPerSession, n)
	}
	return r, nil
}
