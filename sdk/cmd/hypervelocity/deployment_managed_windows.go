//go:build windows && hvwindowsstorage && hvwindowsbroker

package main

import (
	"errors"
	"path/filepath"
	"strings"
)

// This mode requires administrator-reviewed deployment of the unchanged bridge.
// The bridge binds exact commands to its protected configuration; the name check
// here is an accidental-misconfiguration guard, not executable authentication.
const managedWindows = true
const deploymentMode = "managed-windows-broker-v1"

func validateEndpointDeployment(signer, key, unlock, audit string, memory bool) error {
	if memory {
		return errors.New("managed Windows requires protected storage")
	}
	if !strings.EqualFold(filepath.Base(signer), "hvsignerbridge.exe") {
		return errors.New("managed Windows requires explicitly deployed hvsignerbridge.exe")
	}
	for _, p := range []string{signer, key, unlock, audit} {
		v := filepath.VolumeName(p)
		if len(v) != 2 || v[1] != ':' || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p[2:], ":\x00\r\n") {
			return errors.New("managed signer requires canonical absolute local paths")
		}
	}
	// The application must not open or inspect the private signer audit directory.
	// The fixed bridge and the real signer validate its path and ACL respectively.
	return nil
}
