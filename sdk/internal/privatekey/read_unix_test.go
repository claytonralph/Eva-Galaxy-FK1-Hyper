//go:build linux || darwin

package privatekey

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReadPrivateKey(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "key")
	k := bytes.Repeat([]byte{4}, 32)
	if e := os.WriteFile(p, k, 0600); e != nil {
		t.Fatal(e)
	}
	got, e := Read(p)
	if e != nil || !bytes.Equal(got, k) {
		t.Fatal(e)
	}
	link := filepath.Join(d, "link")
	if e = os.Symlink(p, link); e != nil {
		t.Fatal(e)
	}
	fifo := filepath.Join(d, "fifo")
	if e = syscall.Mkfifo(fifo, 0600); e != nil {
		t.Fatal(e)
	}
	wide := filepath.Join(d, "wide")
	if e = os.WriteFile(wide, k, 0644); e != nil {
		t.Fatal(e)
	}
	wrong := filepath.Join(d, "wrong")
	if e = os.WriteFile(wrong, k[:31], 0600); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{link, fifo, wide, wrong, d} {
		if b, e := Read(name); e == nil {
			clear(b)
			t.Fatalf("unsafe file accepted: %s", name)
		}
	}
}
