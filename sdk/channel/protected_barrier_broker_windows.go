//go:build windows && hvwindowsstorage && hvwindowsbroker

package channel

import (
	"fmt"
	"path/filepath"
	"vtmlabs.local/evachannel/internal/winbarrier"
)

// Opt-in qualification candidate. A failed service operation is fatal;
// no fallback to direct, ordinary file or directory-only flushes.
func syncPrivateDir(dir string) error {
	p, e := winPath(dir, false)
	if e != nil {
		return e
	}
	if e = winbarrier.Flush(filepath.VolumeName(p) + `\`); e != nil {
		return fmt.Errorf("channel: strict brokered volume flush failed: %w", e)
	}
	return nil
}
