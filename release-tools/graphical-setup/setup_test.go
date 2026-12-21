package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEmbeddedSetup(t *testing.T) {
	// Hosted Windows runners can place TEMP below redirected or short-name paths.
	// Exercise a real parent directory without weakening the installer path guard.
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := filepath.Join(parent, "install")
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
