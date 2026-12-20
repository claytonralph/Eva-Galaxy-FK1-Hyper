package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const app = "S-1-5-21-1-2-3-1001"
const signer = "S-1-5-21-1-2-3-1002"

func TestDeploymentSID(t *testing.T) {
	for _, s := range []string{app, app + "\n", app + "\r\n"} {
		if v, e := deploymentSID(strings.NewReader(s)); e != nil || v != app {
			t.Fatal(v, e)
		}
	}
	for _, s := range []string{"S-1-5-18", app + "\n" + signer, app + " ", "S-1-5-21-1-2-3-4294967296", strings.Repeat("a", 257), "S-1-5-21-01-2-3-1001"} {
		if _, e := deploymentSID(strings.NewReader(s)); e == nil {
			t.Fatal(s)
		}
	}
}
func TestConfig(t *testing.T) {
	raw := `{"instance":"fk1hyper-managed","app_sid":"` + app + `","signer_sid":"` + signer + `","binary":"binary","key":"key","unlock":"unlock","audit":"audit"}`
	f := func(s string) error {
		return validateConfig(strings.NewReader(s), "fk1hyper-managed", app, signer, "binary", "key", "unlock", "audit")
	}
	if e := f(raw); e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{raw + "{}", strings.Replace(raw, `"binary":"binary"`, `"binary":"evil"`, 1), strings.Replace(raw, `"key":"key"`, `"key":"key","key":"key"`, 1), strings.Replace(raw, signer, app, 1), strings.Replace(raw, `"audit":"audit"`, `"audit":null`, 1)} {
		if e := f(s); e == nil {
			t.Fatal(s)
		}
	}
}
func TestHash(t *testing.T) {
	p := filepath.Join(t.TempDir(), "file")
	os.WriteFile(p, []byte("ok"), 0600)
	h := fmt.Sprintf("%x", sha256.Sum256([]byte("ok")))
	if e := verifyFile(p, h); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(p, []byte("bad"), 0600)
	if e := verifyFile(p, h); e == nil {
		t.Fatal("tampering accepted")
	}
}

func TestLifecycle(t *testing.T) {
	root := `E:\EvaFk1HyperManagedCandidate`
	digest := strings.Repeat("A", 64)
	raw := `{"root":"E:\\EvaFk1HyperManagedCandidate","service":"EvaFk1HyperManagedCandidate","command":"fixed command","task":"EvaFk1HyperSignerCandidate","taskPrincipal":"MACHINE\\signer","signerAccount":"signer","appSID":"` + app + `","signerSID":"` + signer + `","publicSHA256":"` + digest + `"}`
	h, e := validateLifecycle(strings.NewReader(raw), root, app, signer)
	if e != nil || h != strings.ToLower(digest) {
		t.Fatal(h, e)
	}
	bad := []string{raw + "{}", strings.Replace(raw, `"root":`, `"root":"other","root":`, 1), strings.Replace(raw, digest, "not-a-digest", 1), strings.Replace(raw, app, signer, 1), strings.Replace(raw, `"signerAccount":"signer"`, `"signerAccount":null`, 1), strings.Replace(raw, `"signerAccount":"signer"`, `"signerAccount":""`, 1), strings.Replace(raw, `"task":"EvaFk1HyperSignerCandidate"`, `"task":"ForeignTask"`, 1), strings.Replace(raw, `"service":"EvaFk1HyperManagedCandidate"`, `"service":"ForeignService"`, 1), strings.Repeat(" ", 8193) + raw}
	for i, b := range bad {
		if _, e := validateLifecycle(strings.NewReader(b), root, app, signer); e == nil {
			t.Fatalf("accepted invalid lifecycle case %d", i)
		}
	}
	if _, e := validateLifecycle(strings.NewReader(raw), `F:\Other`, app, signer); e == nil {
		t.Fatal("wrong root accepted")
	}
}

func TestVerifyFileType(t *testing.T) {
	dir := t.TempDir()
	if e := verifyFile(dir, strings.Repeat("0", 64)); e == nil {
		t.Fatal("directory accepted")
	}
	p := filepath.Join(dir, "identity.pub")
	if e := os.WriteFile(p, []byte("identity"), 0600); e != nil {
		t.Fatal(e)
	}
	h := fmt.Sprintf("%x", sha256.Sum256([]byte("identity")))
	if e := verifyFile(p, h); e != nil {
		t.Fatal(e)
	}
	l := filepath.Join(dir, "link")
	if e := os.Symlink(p, l); e == nil {
		if e := verifyFile(l, h); e == nil {
			t.Fatal("symlink accepted")
		}
	}
	if e := os.WriteFile(p, []byte("different"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := verifyFile(p, h); e == nil {
		t.Fatal("public identity replacement accepted")
	}
}

func TestDeploymentComplete(t *testing.T) {
	if e := validateCompletion(strings.NewReader(completionMarker)); e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{"", completionMarker + "\n", completionMarker + "x", strings.Repeat("a", 200)} {
		if e := validateCompletion(strings.NewReader(v)); e == nil {
			t.Fatal("invalid completion marker accepted")
		}
	}
}
