// Copyright 2026 VTM Labs. SPDX-License-Identifier: Apache-2.0
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

//go:embed managed.zip
var bundle []byte
var accountName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_. -]{0,19}$`)

var stagePath = regexp.MustCompile(`^[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)+FK1Setup-[0-9a-f]{32}$`)
var localSID = regexp.MustCompile(`^S-1-5-21-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})$`)

func validSID(s string) bool {
	if !localSID.MatchString(s) {
		return false
	}
	for _, p := range strings.Split(s, "-")[4:] {
		if _, e := strconv.ParseUint(p, 10, 32); e != nil {
			return false
		}
	}
	return true
}
func validStage(s string) bool {
	if !stagePath.MatchString(s) {
		return false
	}
	for _, p := range strings.Split(s[3:], `\`) {
		if p == "." || p == ".." || strings.HasSuffix(p, ".") || strings.HasSuffix(p, " ") {
			return false
		}
	}
	return true
}

func validAccount(s string) bool {
	return accountName.MatchString(s) && s[len(s)-1] != ' ' && s[len(s)-1] != '.'
}
func verifyBundle(data []byte) (map[string]*zip.File, error) {
	z, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return nil, e
	}
	out := map[string]*zip.File{}
	for _, f := range z.File {
		want, ok := expected[f.Name]
		if !ok || out[f.Name] != nil || !f.Mode().IsRegular() || f.UncompressedSize64 > 128<<20 {
			return nil, fmt.Errorf("unexpected bundle entry: %s", f.Name)
		}
		r, e := f.Open()
		if e != nil {
			return nil, e
		}
		h := sha256.New()
		_, e = io.Copy(h, r)
		r.Close()
		if e != nil || fmt.Sprintf("%x", h.Sum(nil)) != want {
			return nil, fmt.Errorf("hash mismatch: %s", f.Name)
		}
		out[f.Name] = f
	}
	if len(out) != len(expected) {
		return nil, fmt.Errorf("missing bundle entry")
	}
	return out, nil
}

// stage is a newly created admin-only root supplied by the native preflight.
func stageBundle(stage string, files map[string]*zip.File) error {
	for _, d := range []string{"payload", "source"} {
		if e := os.Mkdir(filepath.Join(stage, d), 0700); e != nil {
			return e
		}
	}
	for n, f := range files {
		r, e := f.Open()
		if e != nil {
			return e
		}
		w, e := os.OpenFile(filepath.Join(stage, filepath.FromSlash(n)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			r.Close()
			return e
		}
		_, e = io.Copy(w, r)
		r.Close()
		if ce := w.Close(); e == nil {
			e = ce
		}
		if e != nil {
			return e
		}
	}
	return nil
}
