// Copyright 2026 VTM Labs. Licensed under Apache-2.0.
// Native portable installer for the exact previously tested desktop payloads.
package main

import (
	"archive/zip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// Set only at build time from the verified original native package.
var payloadHash string
var target string

type entry struct {
	dir  bool
	link string
	sum  [32]byte
	mode os.FileMode
	file *zip.File
}

func digest(r io.Reader) ([32]byte, error) {
	h := sha256.New()
	_, err := io.Copy(h, r)
	var a [32]byte
	copy(a[:], h.Sum(nil))
	return a, err
}
func safeName(n string) bool {
	if n == "" || path.Clean(n) != n || strings.HasPrefix(n, "/") || strings.ContainsAny(n, "\\:\x00") {
		return false
	}
	for _, p := range strings.Split(n, "/") {
		if p == "." || p == ".." || p == "" || strings.HasSuffix(p, ".") || strings.HasSuffix(p, " ") {
			return false
		}
	}
	return true
}
func inventory(z *zip.Reader, kind string) (map[string]entry, error) {
	root := "EVA-HYPERVELOCITY"
	if kind == "darwin" {
		root += ".app"
	}
	m := map[string]entry{}
	fold := map[string]string{}
	var total uint64
	for _, f := range z.File {
		n := strings.TrimSuffix(f.Name, "/")
		if !safeName(n) {
			return nil, fmt.Errorf("unsafe ZIP path %q", n)
		}
		if kind == "darwin" && (n == "__MACOSX" || strings.HasPrefix(n, "__MACOSX/")) {
			continue
		} // ditto consumes AppleDouble metadata.
		if n != root && !strings.HasPrefix(n, root+"/") {
			return nil, fmt.Errorf("unexpected payload path %q", n)
		}
		if _, ok := m[n]; ok {
			return nil, fmt.Errorf("duplicate %q", n)
		}
		lower := strings.ToLower(n)
		if old, ok := fold[lower]; ok && old != n {
			return nil, fmt.Errorf("case collision %q", n)
		}
		fold[lower] = n
		if f.UncompressedSize64 > 256<<20 || total > 512<<20-f.UncompressedSize64 {
			return nil, errors.New("payload too large")
		}
		total += f.UncompressedSize64
		e := entry{dir: f.FileInfo().IsDir(), mode: f.Mode(), file: f}
		if !e.dir {
			r, err := f.Open()
			if err != nil {
				return nil, err
			}
			if e.mode&os.ModeSymlink != 0 && kind == "darwin" {
				b, er := io.ReadAll(io.LimitReader(r, 4097))
				e.link = string(b)
				err = er
				dest := path.Clean(path.Join(path.Dir(n), e.link))
				if len(b) > 4096 || e.link == "" || strings.HasPrefix(e.link, "/") || strings.ContainsAny(e.link, "\\:\x00") || (dest != root && !strings.HasPrefix(dest, root+"/")) {
					err = errors.New("unsafe symlink")
				}
			} else if e.mode.IsRegular() {
				e.sum, err = digest(r)
			} else {
				err = errors.New("unsupported ZIP entry type")
			}
			err = errors.Join(err, r.Close())
			if err != nil {
				return nil, fmt.Errorf("%s: %w", n, err)
			}
		}
		m[n] = e
	}
	for n := range m {
		for p := path.Dir(n); p != "."; p = path.Dir(p) {
			if e, ok := m[p]; ok {
				if !e.dir {
					return nil, fmt.Errorf("non-directory ancestor %q", p)
				}
			} else {
				return nil, fmt.Errorf("missing directory %q", p)
			}
		}
	}
	if e, ok := m[root]; !ok || !e.dir {
		return nil, errors.New("missing application root")
	}
	return m, nil
}
func verify(root string, m map[string]entry, kind string) error {
	st, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("unsafe install directory")
	}
	seen := map[string]bool{}
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		n := filepath.ToSlash(rel)
		e, ok := m[n]
		if !ok {
			return fmt.Errorf("unexpected installed file: %s", n)
		}
		seen[n] = true
		st, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if e.dir {
			if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("directory mismatch: %s", n)
			}
			return nil
		}
		if e.link != "" {
			if st.Mode()&os.ModeSymlink == 0 {
				return fmt.Errorf("symlink mismatch: %s", n)
			}
			l, err := os.Readlink(p)
			if err != nil || l != e.link {
				return fmt.Errorf("symlink target mismatch: %s", n)
			}
			return nil
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("file type mismatch: %s", n)
		}
		if kind == "darwin" && st.Mode().Perm()&0111 != e.mode.Perm()&0111 {
			return fmt.Errorf("execute bits mismatch: %s", n)
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		h, err := digest(f)
		err = errors.Join(err, f.Close())
		if err != nil || h != e.sum {
			return fmt.Errorf("file hash mismatch: %s", n)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(seen) != len(m) {
		return errors.New("missing installed entries")
	}
	return nil
}
func ordered(m map[string]entry) []string {
	a := make([]string, 0, len(m))
	for n := range m {
		a = append(a, n)
	}
	sort.Strings(a)
	return a
}
func install(root, archive string, m map[string]entry, kind string) error {
	if err := os.Mkdir(root, 0700); err != nil {
		return err
	} // refuse existing roots, including empty ones
	if kind == "darwin" && runtime.GOOS == "darwin" {
		// ditto reopens its pathname. Copy to a fresh private file and verify
		// again rather than pass the original pathname after the first hash.
		src, err := os.Open(archive)
		if err != nil {
			return err
		}
		tmp, err := os.CreateTemp(root, ".payload-*.zip")
		if err != nil {
			src.Close()
			return err
		}
		name := tmp.Name()
		defer os.Remove(name)
		h := sha256.New()
		_, err = io.Copy(io.MultiWriter(tmp, h), src)
		err = errors.Join(err, tmp.Sync(), tmp.Close(), src.Close())
		if err != nil {
			return err
		}
		if fmt.Sprintf("%x", h.Sum(nil)) != payloadHash {
			return errors.New("staged payload SHA-256 mismatch")
		}
		c := exec.Command("/usr/bin/ditto", "-x", "-k", name, root)
		c.Stdout = os.Stdout
		c.Stderr = os.Stderr
		if err := c.Run(); err != nil {
			return err
		}
		if err := os.Remove(name); err != nil {
			return err
		}
	} else {
		// Windows native extraction; POSIX branch also supports local verification tests.
		for _, n := range ordered(m) {
			e := m[n]
			p := filepath.Join(root, filepath.FromSlash(n))
			if e.dir {
				if err := os.Mkdir(p, 0700); err != nil {
					return err
				}
				continue
			}
			if e.link != "" {
				if err := os.Symlink(e.link, p); err != nil {
					return err
				}
				continue
			}
			r, err := e.file.Open()
			if err != nil {
				return err
			}
			mode := os.FileMode(0600) | e.mode.Perm()&0111
			f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
			if err != nil {
				r.Close()
				return err
			}
			_, err = io.Copy(f, r)
			err = errors.Join(err, f.Sync(), f.Close(), r.Close())
			if err != nil {
				return err
			}
		}
	}
	return verify(root, m, kind)
}
func uninstall(root string, m map[string]entry, kind string) error {
	if err := verify(root, m, kind); err != nil {
		return fmt.Errorf("refusing removal; preserve user files: %w", err)
	}
	a := ordered(m)
	for i := len(a) - 1; i >= 0; i-- {
		if err := os.Remove(filepath.Join(root, filepath.FromSlash(a[i]))); err != nil {
			return err
		}
	}
	return os.Remove(root)
}
func cliMain() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "REFUSED/FAILED:", err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) != 4 {
		return errors.New("usage: hv-install install|verify|uninstall PAYLOAD.zip NEW_OR_EXISTING_INSTALL_DIRECTORY; close app first; trusted parent required")
	}
	if target != runtime.GOOS+"-"+runtime.GOARCH {
		return errors.New("installer target mismatch")
	}
	action, archive, root := os.Args[1], os.Args[2], os.Args[3]
	if action != "install" && action != "verify" && action != "uninstall" {
		return errors.New("unknown action")
	}
	var err error
	root, err = filepath.Abs(root)
	if err != nil {
		return err
	}
	archive, err = filepath.Abs(archive)
	if err != nil {
		return err
	}
	parent := filepath.Dir(root)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return err
	}
	if !(filepath.Clean(resolved) == filepath.Clean(parent) || runtime.GOOS == "windows" && strings.EqualFold(filepath.Clean(resolved), filepath.Clean(parent))) {
		return errors.New("symlinked install parent refused; choose a real trusted directory")
	}
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	h, err := digest(f)
	if err != nil {
		return err
	}
	if fmt.Sprintf("%x", h) != payloadHash {
		return errors.New("payload SHA-256 mismatch")
	}
	z, err := zip.NewReader(f, st.Size())
	if err != nil {
		return err
	}
	m, err := inventory(z, runtime.GOOS)
	if err != nil {
		return err
	}
	switch action {
	case "install":
		err = install(root, archive, m, runtime.GOOS)
	case "verify":
		err = verify(root, m, runtime.GOOS)
	case "uninstall":
		err = uninstall(root, m, runtime.GOOS)
	}
	if err == nil {
		fmt.Printf("PASS %s (%d payload entries); experimental candidate only\n", action, len(m))
	}
	return err
}
