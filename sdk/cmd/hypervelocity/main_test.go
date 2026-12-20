//go:build linux || darwin

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSeparateKeyMaterial(t *testing.T) {
	dir := t.TempDir()
	signer := filepath.Join(dir, "eva-signerd")
	build := exec.Command("go", "build", "-o", signer, "../eva-signerd")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, b)
	}
	identity := filepath.Join(dir, "identity")
	store := filepath.Join(dir, "store")
	k := bytes.Repeat([]byte{1}, 32)
	if err := os.WriteFile(identity, k, 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkSeparateKeys(signer, k, identity); err == nil {
		t.Fatal("same key accepted")
	}
	if err := os.WriteFile(store, k, 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkSeparateKeys(signer, k, store); err == nil {
		t.Fatal("copied key accepted")
	}
	if err := os.Remove(store); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(identity, store); err != nil {
		t.Fatal(err)
	}
	if err := checkSeparateKeys(signer, k, store); err == nil {
		t.Fatal("hardlink key accepted")
	}
	if err := checkSeparateKeys(signer, bytes.Repeat([]byte{2}, 32), identity); err != nil {
		t.Fatal(err)
	}
	if err := checkSeparateKeys(filepath.Join(dir, "missing"), k, identity); err == nil {
		t.Fatal("missing signer accepted")
	}
}
