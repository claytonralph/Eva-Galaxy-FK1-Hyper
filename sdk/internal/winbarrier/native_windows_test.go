//go:build windows

package winbarrier

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"unsafe"
)

// Explicit mode avoids counting an unavailable service as a native PASS.
// Run on disposable native Windows as a standard, non-admin user.
func TestNativeBrokerBoundary(t *testing.T) {
	mode := os.Getenv("HV_BROKER_TEST_MODE")
	if mode != "offline" && mode != "online" && mode != "unauthorized" {
		t.Fatal("set HV_BROKER_TEST_MODE=offline, online, or unauthorized")
	}
	sid, e := currentSID()
	if e != nil || !ValidAccountSID(sid) {
		t.Fatal("ordinary account SID required", e)
	}
	root := filepath.VolumeName(t.TempDir()) + `\`
	volume, e := VolumeForRoot(root)
	if e != nil {
		t.Fatal(e)
	}
	// Prove the current process cannot directly obtain the raw-volume write handle.
	if e := checkVolume(volume); e != nil {
		t.Fatal("invalid test volume", e)
	}
	if h, e := openVolume(volume); e == nil {
		syscall.CloseHandle(h)
		t.Fatal("direct privileged volume access available; invalid test context")
	} else if !errors.Is(e, syscall.ERROR_ACCESS_DENIED) {
		t.Fatal("direct access not demonstrably denied", e)
	}
	t.Log("direct raw volume access refused")
	switch mode {
	case "offline":
		if e := Flush(root); !errors.Is(e, syscall.ERROR_FILE_NOT_FOUND) {
			t.Fatal("expected missing service", e)
		}
		name, e := PipeName(volume)
		if e != nil {
			t.Fatal(e)
		}
		p, e := syscall.UTF16PtrFromString(name)
		if e != nil {
			t.Fatal(e)
		}
		// A same-account, first-instance pipe must not be trusted. No response is sent.
		raw, _, e := createPipe.Call(uintptr(unsafe.Pointer(p)), 3|0x80000, 4|2|1|8, 1, 256, 256, 0, 0)
		if raw == ^uintptr(0) {
			t.Fatal("unable to create impostor fixture", e)
		}
		defer syscall.CloseHandle(syscall.Handle(raw))
		if e = Flush(root); e == nil {
			t.Fatal("impostor pipe accepted")
		} else if e.Error() != "flush pipe is not owned by LocalSystem" {
			t.Fatal("impostor not demonstrably rejected by owner check", e)
		}
		t.Log("absent broker and same-account pipe impostor refused")
	case "online":
		for i := 0; i < 20; i++ {
			if e := Flush(root); e != nil {
				t.Fatalf("flush %d: %v", i, e)
			}
		}
		t.Log("20 actual broker acknowledgements")
	case "unauthorized":
		if e := Flush(root); !errors.Is(e, syscall.ERROR_ACCESS_DENIED) {
			t.Fatal("expected access denied for unauthorized user", e)
		} else {
			t.Log("unauthorised request refused:", e)
		}
	}
}
