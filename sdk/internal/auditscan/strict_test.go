package auditscan

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

const provision = `{"time":"2026-12-08T00:00:00Z","sequence":1,"family":"provision","outcome":"created"}`

func strictLock(n int) string {
	return fmt.Sprintf(`{"time":"2026-12-08T00:00:00Z","sequence":%d,"family":"slock","session_hash":"%s","epoch":1,"role":"client","outcome":"signed"}`, n, strings.Repeat("a", 64))
}
func TestStrictJournals(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lines []string
		ok    bool
	}{
		{"valid", []string{provision, strictLock(2)}, true},
		{"empty", nil, false},
		{"valid-session-start", []string{strictLock(1)}, true},
		{"missing-start", []string{strictLock(2)}, false},
		{"gap", []string{provision, strictLock(3)}, false},
		{"duplicate", []string{provision, strictLock(2), strictLock(2)}, false},
		{"missing-fields", []string{provision, `{"sequence":2}`}, false},
		{"bad-hash", []string{provision, strings.Replace(strictLock(2), strings.Repeat("a", 64), "bad", 1)}, false},
		{"bad-role", []string{provision, strings.Replace(strictLock(2), "client", "invalid", 1)}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			write(t, d, "signer-audit-a.jsonl", tc.lines...)
			if e := ValidateJournals(d); (e == nil) != tc.ok {
				t.Fatal(e)
			}
		})
	}
	d := t.TempDir()
	if ValidateJournals(d) == nil {
		t.Fatal("empty directory accepted")
	}
	if ValidateJournals(filepath.Join(d, "missing")) == nil {
		t.Fatal("missing directory accepted")
	}
}
