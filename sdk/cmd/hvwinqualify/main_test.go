package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClassification(t *testing.T) {
	for _, v := range []struct {
		text string
		code int
		want string
	}{{"--- PASS: TestX (0s)\nPASS\n", 0, "PASS"}, {"--- SKIP: TestX (0s)\nPASS\n", 0, "BLOCKED"}, {"PASS\n", 0, "FAIL"}, {"--- PASS: TestX (0s)\nPASS\n", 1, "FAIL"}} {
		got, _ := classify(v.text, v.code, []string{"TestX"})
		if got != v.want {
			t.Fatal(got, v.want)
		}
	}
}
func TestIntegrityAndEvidenceZip(t *testing.T) {
	d := t.TempDir()
	var m strings.Builder
	for _, n := range expected {
		p := filepath.Join(d, filepath.FromSlash(n))
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, []byte(n), 0600); e != nil {
			t.Fatal(e)
		}
		h, e := digest(p)
		if e != nil {
			t.Fatal(e)
		}
		m.WriteString(h + "  " + n + "\n")
	}
	if e := os.WriteFile(filepath.Join(d, "SHA256SUMS.txt"), []byte(m.String()), 0600); e != nil {
		t.Fatal(e)
	}
	if e := verify(d); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(d, "READ-ME-FIRST.txt"), []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := verify(d); e == nil {
		t.Fatal("tamper accepted")
	}
	out := filepath.Join(d, "result")
	os.Mkdir(out, 0700)
	p, e := seal(out, report{Revision: revision, Gates: []gate{{Name: "test", Status: "BLOCKED"}}})
	if e != nil {
		t.Fatal(e)
	}
	z, e := zip.OpenReader(p)
	if e != nil {
		t.Fatal(e)
	}
	defer z.Close()
	if len(z.File) != 2 {
		t.Fatal(len(z.File))
	}
}
