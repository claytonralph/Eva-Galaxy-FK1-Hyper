package auditscan

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ValidateJournals is a structural completeness check on supplied journals only.
// A successful scan does not authenticate the logs or establish their completeness.
func ValidateJournals(dirs ...string) error {
	if len(dirs) == 0 {
		return fmt.Errorf("audit: no directories supplied")
	}
	seen := map[string]bool{}
	for _, dir := range dirs {
		files, err := filepath.Glob(filepath.Join(dir, "signer-audit-*.jsonl"))
		if err != nil {
			return err
		}
		if len(files) == 0 {
			return fmt.Errorf("audit: no journals in %s", dir)
		}
		for _, name := range files {
			info, err := os.Lstat(name)
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("audit: nonregular journal %s", name)
			}
			abs, err := filepath.Abs(name)
			if err != nil {
				return err
			}
			if seen[abs] {
				return fmt.Errorf("audit: duplicate path %s", name)
			}
			seen[abs] = true
			if err = validateJournal(name, info); err != nil {
				return err
			}
		}
	}
	return nil
}
func validateJournal(name string, before os.FileInfo) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(before, after) {
		return fmt.Errorf("audit: journal changed while opening %s", name)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var seq uint64
	for sc.Scan() {
		var e entry
		if err = json.Unmarshal(sc.Bytes(), &e); err != nil {
			return fmt.Errorf("audit: invalid JSON %s line %d", name, seq+1)
		}
		if _, err = time.Parse(time.RFC3339Nano, e.Time); err != nil || e.Sequence != seq+1 || e.Family == "" || e.Outcome == "" {
			return fmt.Errorf("audit: invalid fields or sequence %s line %d", name, seq+1)
		}
		if e.Family == "slock" {
			h, err := hex.DecodeString(e.SessionHash)
			if err != nil || len(h) != 32 || e.Epoch == nil {
				return fmt.Errorf("audit: invalid LOCK metadata %s line %d", name, seq+1)
			}
			switch e.Outcome {
			case "signed", "conflict", "capacity", "wrong-role", "unavailable":
			default:
				return fmt.Errorf("audit: unknown LOCK outcome %s line %d", name, seq+1)
			}
			if e.Role != "client" && e.Role != "server" && !(e.Role == "invalid" && e.Outcome != "signed") {
				return fmt.Errorf("audit: invalid LOCK role %s line %d", name, seq+1)
			}
		}
		seq++
	}
	if err = sc.Err(); err != nil {
		return err
	}
	if seq == 0 {
		return fmt.Errorf("audit: empty journal %s", name)
	}
	return nil
}
