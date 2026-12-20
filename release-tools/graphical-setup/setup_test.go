package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEmbeddedSetup(t *testing.T) {
	r := filepath.Join(t.TempDir(), "install")
	p := func(string) {}
	if err := setup("install", r, p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(appPath(r)); err != nil {
		t.Fatal(err)
	}
	if err := setup("install", r, p); err != nil {
		t.Fatal(err)
	}
	if err := setup("verify", r, p); err != nil {
		t.Fatal(err)
	}
	x := filepath.Join(r, "user-file")
	os.WriteFile(x, []byte("keep"), 0600)
	if err := setup("verify", r, p); err == nil {
		t.Fatal("unexpected verified launch")
	}
	if err := setup("uninstall", r, p); err == nil {
		t.Fatal("unexpected removal")
	}
	if b, _ := os.ReadFile(x); string(b) != "keep" {
		t.Fatal("lost data")
	}
	os.Remove(x)
	if err := setup("uninstall", r, p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(r); !os.IsNotExist(err) {
		t.Fatal("directory remains")
	}
}
