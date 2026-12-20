//go:build linux || darwin

package channel

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
)

var faultStages = []string{"create", "write", "file-sync", "after-file-sync", "rename", "after-rename", "directory-sync", "after-directory-sync"}

func postRename(stage string) bool {
	return stage == "after-rename" || stage == "directory-sync" || stage == "after-directory-sync"
}
func faultFixture(t *testing.T) (string, []byte, *ProtectedStore) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "store")
	key := bytes.Repeat([]byte{19}, 32) // disposable synthetic fixture only
	s, err := CreateProtectedStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SaveMeta(Meta{Version: 1, ID: ChannelID{1}}); err != nil {
		t.Fatal(err)
	}
	if err = s.Append(StoredMsg{1, []byte("old")}); err != nil {
		t.Fatal(err)
	}
	return dir, key, s
}
func checkFaultRecovery(t *testing.T, dir string, key []byte, stage string) {
	t.Helper()
	s, err := OpenProtectedStore(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, out, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	want := 1
	if postRename(stage) {
		want = 2
	}
	if len(out) != want || out[0].Seq != 1 || string(out[0].Data) != "old" {
		t.Fatalf("stage %s: invalid recovered queue length=%d want=%d", stage, len(out), want)
	}
	if want == 2 && (out[1].Seq != 2 || string(out[1].Data) != "new") {
		t.Fatal("wrong new record")
	}
	// Continue after reopening: no stale lock or corrupt sequence.
	if err = s.Append(StoredMsg{uint64(want + 1), []byte("continued")}); err != nil {
		t.Fatal(err)
	}
}
func TestProtectedInjectedWriteFailures(t *testing.T) {
	for _, stage := range faultStages {
		t.Run(stage, func(t *testing.T) {
			dir, key, s := faultFixture(t)
			s.writeFault = func(at string) error {
				if at == stage {
					return syscall.ENOSPC
				}
				return nil
			}
			if err := s.Append(StoredMsg{2, []byte("new")}); !errors.Is(err, syscall.ENOSPC) {
				t.Fatalf("expected injected failure: %v", err)
			}
			if _, _, err := s.Load(); !errors.Is(err, syscall.ENOSPC) {
				t.Fatal("poisoned handle accepted read", err)
			}
			if err := s.Append(StoredMsg{2, []byte("retry")}); !errors.Is(err, syscall.ENOSPC) {
				t.Fatal("poisoned handle accepted retry", err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			checkFaultRecovery(t, dir, key, stage)
		})
	}
}
func TestProtectedCrashHelper(t *testing.T) {
	stage := os.Getenv("HV_TEST_CRASH_STAGE")
	if stage == "" {
		return
	}
	s, err := OpenProtectedStore(os.Getenv("HV_TEST_CRASH_DIR"), bytes.Repeat([]byte{19}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s.writeFault = func(at string) error {
		if at == stage {
			syscall.Kill(os.Getpid(), syscall.SIGKILL)
			panic("SIGKILL returned")
		}
		return nil
	}
	if err = s.Append(StoredMsg{2, []byte("new")}); err != nil {
		t.Fatal(err)
	}
	t.Fatal("crash stage never reached")
}
func TestProtectedProcessCrashBoundaries(t *testing.T) {
	for _, stage := range faultStages {
		t.Run(stage, func(t *testing.T) {
			dir, key, s := faultFixture(t)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestProtectedCrashHelper$")
			cmd.Env = append(os.Environ(), "HV_TEST_CRASH_STAGE="+stage, "HV_TEST_CRASH_DIR="+dir)
			err := cmd.Run()
			var ee *exec.ExitError
			if !errors.As(err, &ee) {
				t.Fatalf("expected SIGKILL: %v", err)
			}
			status, ok := ee.Sys().(syscall.WaitStatus)
			if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
				t.Fatalf("unexpected crash status: %v", ee)
			}
			checkFaultRecovery(t, dir, key, stage)
		})
	}
}
