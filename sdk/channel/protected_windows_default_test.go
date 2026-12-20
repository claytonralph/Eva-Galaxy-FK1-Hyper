//go:build windows && !hvwindowsstorage

package channel

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsDefaultProtectedFailClosed(t *testing.T) {
	for _, journal := range []bool{false, true} {
		p := filepath.Join(t.TempDir(), "store")
		var e error
		if journal {
			_, e = CreateJournalStore(p, make([]byte, 32), nil)
		} else {
			_, e = CreateProtectedStore(p, make([]byte, 32))
		}
		if !errors.Is(e, ErrProtectedPlatform) {
			t.Fatal(e)
		}
		if _, e = os.Lstat(p); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("unsupported store mutated disk", e)
		}
	}
}
