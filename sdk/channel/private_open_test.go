//go:build linux || darwin

package channel

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPrivateOpenRejectsUnsafeObjects(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "state")
	if err := os.WriteFile(p, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := openPrivateExisting(p, true)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err = os.Rename(p, p+".old"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(p, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = checkOpenedPrivate(f, p, nil); err == nil {
		t.Fatal("replaced inode accepted")
	}
	link := filepath.Join(d, "link")
	if err = os.Symlink(p, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(d, "fifo")
	if err = syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	wide := filepath.Join(d, "wide")
	if err = os.WriteFile(wide, nil, 0644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{link, fifo, wide, d} {
		for _, write := range []bool{false, true} {
			if got, err := openPrivateExisting(name, write); err == nil {
				got.Close()
				t.Fatalf("unsafe object accepted: %s", name)
			}
		}
	}
}
func TestLockRejectsUnsafeObjects(t *testing.T) {
	for _, kind := range []string{"symlink", "fifo", "wide"} {
		t.Run(kind, func(t *testing.T) {
			d := t.TempDir()
			p := filepath.Join(d, ".lock")
			var err error
			switch kind {
			case "symlink":
				err = os.Symlink(filepath.Join(d, "missing"), p)
			case "fifo":
				err = syscall.Mkfifo(p, 0600)
			case "wide":
				err = os.WriteFile(p, nil, 0644)
			}
			if err != nil {
				t.Fatal(err)
			}
			if f, err := lockProtected(d); err == nil {
				f.Close()
				t.Fatal("unsafe lock accepted")
			}
		})
	}
}
