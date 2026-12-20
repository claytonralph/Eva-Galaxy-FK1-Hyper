//go:build windows && hvwindowsstorage && hvwindowsbroker

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAdapter(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "file")
	if e := os.WriteFile(f, []byte("x"), 0600); e != nil {
		t.Fatal(e)
	}
	n := 0
	refusal := errors.New("broker refused")
	fn := func(p string) error {
		n++
		if p != d {
			t.Fatal(p)
		}
		return refusal
	}
	for _, a := range [][]string{nil, {"relative"}, {f}, {d, d}, {filepath.Join(d, "missing")}} {
		if run(a, fn) == nil {
			t.Fatal("accepted invalid input")
		}
	}
	if n != 0 {
		t.Fatal("invalid path reached broker")
	}
	if e := run([]string{d}, fn); !errors.Is(e, refusal) || n != 1 {
		t.Fatal("did not propagate refusal", e, n)
	}
	if e := run([]string{d}, func(string) error { return nil }); e != nil {
		t.Fatal(e)
	}
}
