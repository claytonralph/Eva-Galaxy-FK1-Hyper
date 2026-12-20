// Copyright 2026 VTM Labs. SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// Only the app principal is configurable. All executable and credential path
// references are fixed relative to the administrator-provisioned deployment.
var accountSID = regexp.MustCompile(`^S-1-5-21-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})-(0|[1-9][0-9]{0,9})$`)

func validSID(s string) bool {
	if !accountSID.MatchString(s) {
		return false
	}
	for _, p := range strings.Split(s, "-")[4:] {
		var n uint64
		if _, e := fmt.Sscan(p, &n); e != nil || n > 4294967295 {
			return false
		}
	}
	return true
}
func deploymentSID(r io.Reader) (string, error) {
	// Deliberately use a one-line record instead of JSON object ambiguity.
	b, e := io.ReadAll(io.LimitReader(r, 257))
	if e != nil {
		return "", e
	}
	s := strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
	if len(b) > 256 || !validSID(s) {
		return "", fmt.Errorf("invalid deployment account SID")
	}
	return s, nil
}
func verifyFile(p, want string) error {
	st, e := os.Lstat(p)
	if e != nil {
		return e
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("non-regular component: %s", p)
	}
	f, e := os.Open(p)
	if e != nil {
		return e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return e
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != want {
		return fmt.Errorf("component integrity mismatch: %s", p)
	}
	return nil
}

// Check the fixed bridge metadata. The bridge independently authenticates its
// pipe owner and app principal. Neither this reader nor the launcher reads keys.
func validateConfig(r io.Reader, instance, app, signer, binary, key, unlock, audit string) error {
	got, e := decodeRecord(r)
	if e != nil {
		return e
	}
	want := map[string]string{"instance": instance, "app_sid": app, "signer_sid": signer, "binary": binary, "key": key, "unlock": unlock, "audit": audit}
	if len(got) != len(want) || !validSID(app) || !validSID(signer) || app == signer {
		return fmt.Errorf("invalid bridge principals or fields")
	}
	for k, v := range want {
		if got[k] != v {
			return fmt.Errorf("unexpected bridge field: %s", k)
		}
	}
	return nil
}

// Strict string-only, bounded, duplicate-free JSON for administrator records.
func decodeRecord(r io.Reader) (map[string]string, error) {
	b, e := io.ReadAll(io.LimitReader(r, 8193))
	if e != nil {
		return nil, e
	}
	if len(b) > 8192 {
		return nil, fmt.Errorf("oversized bridge configuration")
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("invalid bridge config")
	}
	got := map[string]string{}
	for d.More() {
		t, e = d.Token()
		k, ok := t.(string)
		if e != nil || !ok {
			return nil, fmt.Errorf("invalid field")
		}
		if _, ok = got[k]; ok {
			return nil, fmt.Errorf("duplicate field")
		}
		var v any
		if e = d.Decode(&v); e != nil {
			return nil, e
		}
		value, ok := v.(string)
		if !ok || value == "" {
			return nil, fmt.Errorf("non-string or empty record field: %s", k)
		}
		got[k] = value
	}
	t, e = d.Token()
	if e != nil || t != json.Delim('}') {
		return nil, fmt.Errorf("invalid end of config")
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, fmt.Errorf("trailing config data")
	}
	return got, nil
}

var hexDigest = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// Bind the public identity to the administrator-created deployment record.
// The record is not a signature and is trusted only inside the protected tree.
func validateLifecycle(r io.Reader, root, app, signer string) (string, error) {
	got, e := decodeRecord(r)
	if e != nil {
		return "", e
	}
	keys := []string{"root", "service", "command", "task", "taskPrincipal", "signerAccount", "appSID", "signerSID", "publicSHA256"}
	if len(got) != len(keys) {
		return "", fmt.Errorf("unexpected lifecycle fields")
	}
	for _, k := range keys {
		if got[k] == "" {
			return "", fmt.Errorf("missing lifecycle field: %s", k)
		}
	}
	if !validSID(app) || !validSID(signer) || app == signer || got["appSID"] != app || got["signerSID"] != signer || got["root"] != root || got["service"] != "EvaFk1HyperManagedCandidate" || got["task"] != "EvaFk1HyperSignerCandidate" || !hexDigest.MatchString(got["publicSHA256"]) {
		return "", fmt.Errorf("lifecycle record does not match this deployment")
	}
	return strings.ToLower(got["publicSHA256"]), nil
}

// An administrator writes this marker only after the registration/startup
// sequence completes; it is not evidence of actual IPC or GUI acceptance.
const completionMarker = "FK1-HYPER-DEPLOYMENT-COMPLETE-v1"

func validateCompletion(r io.Reader) error {
	b, e := io.ReadAll(io.LimitReader(r, 128))
	if e != nil {
		return e
	}
	if string(b) != completionMarker {
		return fmt.Errorf("deployment not marked complete")
	}
	return nil
}
