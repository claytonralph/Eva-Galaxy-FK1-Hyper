package main

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExactBundle(t *testing.T) {
	f, e := verifyBundle(bundle)
	if e != nil || len(f) != 8 {
		t.Fatalf("%v %d", e, len(f))
	}
	p := t.TempDir()
	if e = stageBundle(p, f); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(p, "payload", "Setup.exe")); e != nil {
		t.Fatal(e)
	}
	if stageBundle(p, f) == nil {
		t.Fatal("overwrite accepted")
	}
}
func TestRejectUnexpected(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create("../foreign")
	w.Write([]byte("x"))
	z.Close()
	if _, e := verifyBundle(b.Bytes()); e == nil {
		t.Fatal("unexpected entry accepted")
	}
}
func TestRejectMissing(t *testing.T) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	z.Close()
	if _, e := verifyBundle(b.Bytes()); e == nil {
		t.Fatal("missing entry accepted")
	}
}
func TestAccounts(t *testing.T) {
	for _, s := range []string{"", "a;foo", "a\\b", "a\"b", "abc ", "a.", "123456789012345678901"} {
		if validAccount(s) {
			t.Fatalf("accepted %q", s)
		}
	}
	if !validAccount("EvaTest") {
		t.Fatal("valid account refused")
	}
}
func TestRejectHashAndDuplicate(t *testing.T) {
	for _, dupe := range []bool{false, true} {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		w, _ := z.Create("source/Deploy-Managed.ps1")
		w.Write([]byte("altered controller"))
		if dupe {
			w, _ = z.Create("source/Deploy-Managed.ps1")
			w.Write([]byte("duplicate"))
		}
		z.Close()
		if _, e := verifyBundle(b.Bytes()); e == nil {
			t.Fatal("altered bundle accepted")
		}
	}
}
func TestStagePath(t *testing.T) {
	if !validStage(`C:\Program Files\FK1Setup-0123456789abcdef0123456789abcdef`) {
		t.Fatal("valid protected path rejected")
	}
	for _, p := range []string{`D:\FK1Setup-0123456789abcdef0123456789abcdef`, `D:\..\FK1Setup-0123456789abcdef0123456789abcdef`, `D:\Program Files.\FK1Setup-0123456789abcdef0123456789abcdef`, `D:\Program Files\FK1Setup-0123456789abcdef0123456789abcdeg`, `\\server\FK1Setup-0123456789abcdef0123456789abcdef`} {
		if validStage(p) {
			t.Fatalf("accepted %q", p)
		}
	}
}
func TestLocalSIDs(t *testing.T) {
	if !validSID("S-1-5-21-123-456-789-1001") {
		t.Fatal("local SID refused")
	}
	for _, v := range []string{"S-1-5-18", "S-1-5-32-544", "S-1-5-21-1-2-3-4294967296", "S-1-5-21-01-2-3-4", "S-1-5-21-1-2-3-4;test", ""} {
		if validSID(v) {
			t.Fatalf("accepted %q", v)
		}
	}
}

func TestConsumerControllerContract(t *testing.T) {
	files, err := verifyBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	f, err := files["source/Deploy-Managed.ps1"].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, forbidden := range []string{"EVAQUAL", "Win32_ComputerSystem", "REVIEWED DISPOSABLE VM", "diskpart", "Format-Volume", "Clear-Disk", "Initialize-Disk", "New-Partition", "New-VHD"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("Unexpected qualification-only or disk-changing operation: %s", forbidden)
		}
	}
	for _, required := range []string{"GetFolderPath", "ApplicationSID", "New-LocalUser", "New-Service", "Get-AppPassword", "launch-account.txt", "S4U", "--preflight", "FK1-HYPER-DEPLOYMENT-COMPLETE-v1"} {
		if !strings.Contains(s, required) {
			t.Fatalf("Missing controller contract: %s", required)
		}
	}
}
