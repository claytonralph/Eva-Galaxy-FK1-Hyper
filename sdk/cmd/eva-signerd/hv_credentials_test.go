//go:build linux || darwin

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestHVKeySeparation(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "identity.unlock")
	k := bytes.Repeat([]byte{7}, 32)
	other := bytes.Repeat([]byte{8}, 32)
	if err := os.WriteFile(p, k, 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(d, "alias")
	if err := os.Link(p, alias); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{p, alias} {
		if err := hvCheckKeys([]string{"-unlock-key", path}, bytes.NewReader(k)); err == nil {
			t.Fatal("reused material accepted")
		}
	}
	for _, input := range [][]byte{nil, k[:31], append(append([]byte{}, k...), 0)} {
		if err := hvCheckKeys([]string{"-unlock-key", p}, bytes.NewReader(input)); err == nil {
			t.Fatal("invalid input accepted")
		}
	}
	if err := hvCheckKeys([]string{"-unlock-key", p}, bytes.NewReader(other)); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "symlink")
	if err := os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	if err := hvCheckKeys([]string{"-unlock-key", link}, bytes.NewReader(other)); err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Chmod(p, 0644); err != nil {
		t.Fatal(err)
	}
	if err := hvCheckKeys([]string{"-unlock-key", p}, bytes.NewReader(other)); err == nil {
		t.Fatal("insecure file accepted")
	}
}
