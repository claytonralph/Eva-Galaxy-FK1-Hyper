// Copyright 2026 VTM Labs. Licensed under Apache-2.0.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

//go:embed payload.zip
var payload []byte

const expectedPayload = "72d6d98717a0868ea1895f3405756146f73ead1028f7191ddbcdf5f08057a2d6"

func setup(action, root string, progress func(string)) error {
	if strings.TrimSpace(root) == "" {
		return errors.New("Choose an installation folder.")
	}
	root, err := filepath.Abs(strings.TrimSpace(root))
	if err != nil {
		return err
	}
	if filepath.Dir(root) == root {
		return errors.New("Choose a new application folder, not a drive root.")
	}
	parent := filepath.Dir(root)
	resolved, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return fmt.Errorf("Choose an existing parent folder: %w", err)
	}
	if !strings.EqualFold(filepath.Clean(resolved), filepath.Clean(parent)) {
		return errors.New("Linked installation parent refused. Choose a trusted real folder.")
	}
	progress("Checking the embedded application package...")
	if fmt.Sprintf("%x", sha256.Sum256(payload)) != expectedPayload {
		return errors.New("Embedded package integrity check failed.")
	}
	z, err := zip.NewReader(bytes.NewReader(payload), int64(len(payload)))
	if err != nil {
		return err
	}
	m, err := inventory(z, "windows")
	if err != nil {
		return err
	}
	switch action {
	case "install":
		if _, e := os.Lstat(root); e == nil {
			progress("Checking existing installation (no overwrite)...")
			return verify(root, m, "windows")
		} else if !os.IsNotExist(e) {
			return e
		}
		progress("Installing application and checking each file...")
		err = install(root, "", m, "windows")
	case "verify":
		progress("Checking every installed application file...")
		err = verify(root, m, "windows")
	case "uninstall":
		progress("Verifying all files before removing the application...")
		err = uninstall(root, m, "windows")
	default:
		return errors.New("Unknown operation")
	}
	if err != nil {
		return err
	}
	return nil
}
func setupDefault() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("LOCALAPPDATA"), "EVA-HYPERVELOCITY-1.0")
	}
	return ""
}
func appPath(root string) string {
	return filepath.Join(root, "EVA-HYPERVELOCITY", "EVA-HYPERVELOCITY.exe")
}
