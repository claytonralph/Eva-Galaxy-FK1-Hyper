package auditscan

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, dir, name string, lines ...string) {
	t.Helper()
	f, err := os.Create(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		fmt.Fprintln(f, l)
	}
	f.Close()
}

func lock(seq int, sh string, ep int, outcome string) string {
	return fmt.Sprintf(`{"time":"t","sequence":%d,"family":"slock","session_hash":"%s","epoch":%d,"role":"client","outcome":"%s"}`, seq, sh, ep, outcome)
}

func TestScanDetectsCrossProcessEquivocation(t *testing.T) {
	d := t.TempDir()
	// process 1 signs epochs 0..2 of session A; a RESTARTED process 2 re-signs epoch 1 (the HV-III demonstration)
	write(t, d, "signer-audit-1.jsonl", lock(1, "A", 0, "signed"), lock(2, "A", 1, "signed"), lock(3, "A", 2, "signed"), lock(4, "A", 2, "conflict"))
	write(t, d, "signer-audit-2.jsonl", lock(1, "A", 1, "signed"), `not json`, lock(2, "B", 0, "capacity"))
	r, err := Scan(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Equivocations) != 1 || r.Equivocations[0].Epoch != 1 || r.Equivocations[0].Signatures != 2 {
		t.Fatalf("%+v", r)
	}
	if r.LockSigned != 4 || r.LockConflicts != 1 || r.LockCapacity != 1 || r.Malformed != 1 || r.Files != 2 {
		t.Fatalf("%+v", r)
	}
}

func TestScanCleanAndSequenceAnomaly(t *testing.T) {
	d := t.TempDir()
	write(t, d, "signer-audit-1.jsonl", lock(5, "A", 0, "signed"), lock(3, "A", 1, "signed"))
	r, err := Scan(d)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Equivocations) != 0 || len(r.SequenceAnomalies) != 1 {
		t.Fatalf("%+v", r)
	}
}
