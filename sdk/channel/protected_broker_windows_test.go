//go:build windows && hvwindowsstorage && hvwindowsbroker

package channel

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestBrokerCredentialGate(t *testing.T) {
	mode := os.Getenv("HV_BROKER_TEST_MODE")
	if mode != "online" && mode != "offline" && mode != "unauthorized" {
		t.Fatal("explicit native mode required")
	}
	parent := t.TempDir()
	dir := filepath.Join(parent, "credential")
	e := WindowsCreateCredentialDirectory(dir)
	if mode != "online" {
		if e == nil {
			t.Fatal("unauthorised/missing service accepted")
		}
		if _, statErr := os.Lstat(dir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("failed barrier mutated disk", statErr)
		}
		return
	}
	if e != nil {
		t.Fatal(e)
	}
	if e = WindowsCredentialDirectory(dir); e != nil {
		t.Fatal(e)
	}
	if e = WindowsGenerateCredentialKey(filepath.Join(dir, "store.key")); e != nil {
		t.Fatal(e)
	}
	k, e := WindowsReadCredentialKey(filepath.Join(dir, "store.key"))
	defer clear(k)
	if e != nil || len(k) != 32 {
		t.Fatal("credential read failed", e)
	}
}
