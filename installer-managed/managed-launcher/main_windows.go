// Copyright 2026 VTM Labs. SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var pins = map[string]string{
	"Setup.exe":                 "ce2e2cfa4524665d58e06cab444b3fc8b5619f58ea0391ee450e136892c71007",
	"bridge/hvsignerbridge.exe": "720e7362aff1f0f101358060d15625d4e3d3dee8a0593c58f73e2f00282061db",
	"bin/eva-signerd.exe":       "fd6293950a7cb655465aa6df3a5c0b5603201d1b02736e250f09cf01dc8f55a9",
	"bin/hvflushservice.exe":    "b9d0ad9691a50b69b8cfe6e75cbcac7675bdc244a1db8884f452cca0e3d9bd94",
	"bin/hypervelocity.exe":     "eceb37a41372328bdec35bf96a8f739ca161185662efd0853fcf726fed3060b9",
	"bin/hvstagebarrier.exe":    "8ffe1c7d07ce34c756d8cb31955b201b439f0e7568d1b4e80b46a528d15c1b93",
}

func readSID(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	return deploymentSID(f)
}
func safePath(p string) error {
	for {
		u, e := syscall.UTF16PtrFromString(p)
		if e != nil {
			return e
		}
		a, e := syscall.GetFileAttributes(u)
		if e != nil {
			return e
		}
		if a&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("reparse path refused: %s", p)
		}
		q := filepath.Dir(p)
		if q == p {
			return nil
		}
		p = q
	}
}
func ordinary(expected string) error {
	t, e := syscall.OpenCurrentProcessToken()
	if e != nil {
		return e
	}
	defer t.Close()
	u, e := t.GetTokenUser()
	if e != nil {
		return e
	}
	sid, e := u.User.Sid.String()
	if e != nil || sid != expected {
		return fmt.Errorf("run as the configured application account")
	}
	var typ, n uint32
	if e = syscall.GetTokenInformation(t, 18, (*byte)(unsafe.Pointer(&typ)), 4, &n); e != nil || n != 4 || typ != 1 {
		return fmt.Errorf("genuine standard-user token required")
	}
	g, e := syscall.StringToSid("S-1-5-32-544")
	if e != nil {
		return e
	}
	var m int32
	r, _, e := syscall.NewLazyDLL("advapi32.dll").NewProc("CheckTokenMembership").Call(0, uintptr(unsafe.Pointer(g)), uintptr(unsafe.Pointer(&m)))
	if r == 0 {
		return e
	}
	if m != 0 {
		return fmt.Errorf("administrator refused")
	}
	return nil
}
func cleanEnv() []string {
	var a []string
	for _, v := range os.Environ() {
		k := strings.ToUpper(strings.SplitN(v, "=", 2)[0])
		if strings.HasPrefix(k, "_PYI_") || strings.HasPrefix(k, "PYTHON") || k == "PYINSTALLER_RESET_ENVIRONMENT" || k == "HV_WINDOWS_STAGING_CANDIDATE" {
			continue
		}
		a = append(a, v)
	}
	return append(a, "PYINSTALLER_RESET_ENVIRONMENT=1")
}
func runCheck(dir, name string, stdin []byte, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.Dir = dir
	c.Env = cleanEnv()
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	c.Stdin = bytes.NewReader(stdin)
	if e := c.Run(); e != nil {
		return fmt.Errorf("%s preflight failed: %w", filepath.Base(name), e)
	}
	return nil
}
func launch(preflight bool) error {
	if len(os.Args) != 1 && !preflight {
		return fmt.Errorf("unexpected launcher arguments")
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	root := filepath.Dir(exe)
	if len(filepath.VolumeName(root)) != 2 || !filepath.IsAbs(root) {
		return fmt.Errorf("local deployment required")
	}
	join := func(n string) string { return filepath.Join(root, filepath.FromSlash(n)) }
	for _, n := range []string{"app.sid", "signer.sid", "bridge/hvsignerbridge.json", "identity.pub", "lifecycle.json", "deployment.complete", "app-work", "installed/EVA-HYPERVELOCITY/EVA-HYPERVELOCITY.exe"} {
		if e = safePath(join(n)); e != nil {
			return e
		}
	}
	for n, h := range pins {
		p := join(n)
		if e = safePath(p); e != nil {
			return e
		}
		if e = verifyFile(p, h); e != nil {
			return e
		}
	}
	app, e := readSID(join("app.sid"))
	if e != nil {
		return e
	}
	signer, e := readSID(join("signer.sid"))
	if e != nil {
		return e
	}
	if e = ordinary(app); e != nil {
		return e
	}
	complete, e := os.Open(join("deployment.complete"))
	if e != nil {
		return e
	}
	e = validateCompletion(complete)
	complete.Close()
	if e != nil {
		return e
	}
	record, e := os.Open(join("lifecycle.json"))
	if e != nil {
		return e
	}
	publicHash, e := validateLifecycle(record, root, app, signer)
	record.Close()
	if e != nil {
		return e
	}
	if e = verifyFile(join("identity.pub"), publicHash); e != nil {
		return e
	}
	prefix := join("signer-work/identity/identity")
	unlock := prefix + ".unlock"
	cfg, e := os.Open(join("bridge/hvsignerbridge.json"))
	if e != nil {
		return e
	}
	e = validateConfig(cfg, "fk1hyper-managed", app, signer, join("bin/eva-signerd.exe"), prefix+".key", unlock, join("signer-work/identity/audit"))
	cfg.Close()
	if e != nil {
		return e
	}
	work := join("app-work")
	if e = runCheck(work, join("Setup.exe"), nil, "--test-verify", join("installed")); e != nil {
		return e
	}
	if e = runCheck(work, join("bin/hvstagebarrier.exe"), nil, work); e != nil {
		return e
	}
	probe := make([]byte, 32)
	if _, e = rand.Read(probe); e != nil {
		return e
	}
	defer clear(probe)
	bridge := join("bridge/hvsignerbridge.exe")
	if e = runCheck(work, bridge, probe, "hv-key-check", "-unlock-key", unlock); e != nil {
		return e
	}
	if preflight {
		fmt.Println("PASS managed installer, broker and signer preflight (not full application acceptance)")
		return nil
	}
	c := exec.Command(join("installed/EVA-HYPERVELOCITY/EVA-HYPERVELOCITY.exe"), "--signer", bridge, "--managed-public", join("identity.pub"))
	c.Dir = work
	c.Env = cleanEnv()
	if e = c.Start(); e != nil {
		return e
	}
	return c.Process.Release()
}
func main() {
	preflight := len(os.Args) == 2 && os.Args[1] == "--preflight"
	if e := launch(preflight); e != nil {
		fmt.Fprintln(os.Stderr, e)
		if preflight {
			os.Exit(1)
		}
		msg, _ := syscall.UTF16PtrFromString("Managed deployment unavailable. No insecure fallback.\n\n" + e.Error())
		title, _ := syscall.UTF16PtrFromString("Eva-Galaxy Fk1-Hyper 1.0")
		syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(msg)), uintptr(unsafe.Pointer(title)), 0x10)
		os.Exit(1)
	}
}
