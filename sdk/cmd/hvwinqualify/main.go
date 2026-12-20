// Compiler-free native Windows qualification runner. No elevation, no network
// except the disposable test loopback; never copies credential files.
package main

import (
	"archive/zip"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

const revision = "1.0.0-experimental-integrated"

var expected = []string{"RUN-WINDOWS-QUALIFICATION.bat", "READ-ME-FIRST.txt", "hvwinqualify.exe", "default/hypervelocity.exe", "default/eva-signerd.exe", "default/evchannel-auditscan.exe", "default/windows-default.test.exe", "candidate/hypervelocity.exe", "candidate/eva-signerd.exe", "candidate/evchannel-auditscan.exe", "candidate/windows-storage-candidate.test.exe", "candidate/windows-integrated.test.exe"}

type gate struct {
	Name     string `json:"gate"`
	Status   string `json:"status"`
	ExitCode *int   `json:"exit_code"`
	Detail   string `json:"detail"`
}
type report struct {
	Revision string `json:"revision"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	UTC      string `json:"utc"`
	Gates    []gate `json:"gates"`
}

func digest(p string) (string, error) {
	f, e := os.Open(p)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func verify(root string) error {
	f, e := os.Open(filepath.Join(root, "SHA256SUMS.txt"))
	if e != nil {
		return e
	}
	defer f.Close()
	want := map[string]bool{}
	for _, p := range expected {
		want[p] = true
	}
	s := bufio.NewScanner(f)
	for s.Scan() {
		h, p, ok := strings.Cut(s.Text(), "  ")
		if !ok || !want[p] || len(h) != 64 {
			return fmt.Errorf("invalid manifest entry: %q", p)
		}
		delete(want, p)
		st, e := os.Lstat(filepath.Join(root, filepath.FromSlash(p)))
		if e != nil || !st.Mode().IsRegular() {
			return fmt.Errorf("missing or nonregular: %s", p)
		}
		actual, e := digest(filepath.Join(root, filepath.FromSlash(p)))
		if e != nil || actual != h {
			return fmt.Errorf("hash mismatch: %s", p)
		}
	}
	if e = s.Err(); e != nil {
		return e
	}
	if len(want) != 0 {
		return errors.New("manifest incomplete")
	}
	return nil
}
func classify(text string, code int, names []string) (string, string) {
	if code != 0 {
		return "FAIL", "native test returned nonzero"
	}
	if regexp.MustCompile(`(?m)^\s*--- SKIP:`).MatchString(text) {
		return "BLOCKED", "mandatory native test skipped; inspect output"
	}
	for _, name := range names {
		if !regexp.MustCompile(`(?m)^\s*--- PASS: ` + regexp.QuoteMeta(name) + `\s`).MatchString(text) {
			return "FAIL", "missing expected PASS: " + name
		}
	}
	if !regexp.MustCompile(`(?m)^PASS\s*$`).MatchString(text) {
		return "FAIL", "missing final PASS"
	}
	return "PASS", "all named native tests passed; scope only"
}
func number(n int) *int { return &n }
func command(root, out, name, exe string, limit time.Duration, args ...string) (int, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(root, filepath.FromSlash(exe)), args...)
	cmd.Dir = root
	cmd.Env = os.Environ()
	filtered := cmd.Env[:0]
	for _, v := range cmd.Env {
		key, _, _ := strings.Cut(v, "=")
		if !strings.EqualFold(key, "HV_WIN_CHILD") && !strings.EqualFold(key, "HV_WIN_DIR") {
			filtered = append(filtered, v)
		}
	}
	cmd.Env = filtered
	cmd.WaitDelay = 5 * time.Second
	if runtime.GOOS == "windows" {
		cmd.Cancel = func() error {
			if cmd.Process == nil {
				return os.ErrProcessDone
			}
			killCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if e := exec.CommandContext(killCtx, filepath.Join(os.Getenv("SystemRoot"), "System32", "taskkill.exe"), "/PID", strconv.Itoa(cmd.Process.Pid), "/T", "/F").Run(); e != nil {
				return cmd.Process.Kill()
			}
			return nil
		}
	}
	stdout, e := os.Create(filepath.Join(out, name+".stdout.log"))
	if e != nil {
		return -1, "", e
	}
	defer stdout.Close()
	stderr, e := os.Create(filepath.Join(out, name+".stderr.log"))
	if e != nil {
		return -1, "", e
	}
	defer stderr.Close()
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	e = cmd.Run()
	stdout.Close()
	stderr.Close()
	b, re := os.ReadFile(stdout.Name())
	if re != nil {
		return -1, "", re
	}
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	if ctx.Err() != nil {
		return code, string(b), ctx.Err()
	}
	return code, string(b), e
}
func execute(root, out string) report {
	r := report{revision, runtime.GOOS, runtime.GOARCH, time.Now().UTC().Format(time.RFC3339), nil}
	add := func(n, s string, code *int, d string) {
		r.Gates = append(r.Gates, gate{n, s, code, d})
		fmt.Printf("%s: %s (%s)\n", n, s, d)
	}
	if e := verify(root); e != nil {
		add("integrity", "FAIL", nil, e.Error())
		return r
	}
	add("integrity", "PASS", number(0), "all expected files matched SHA-256")
	if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" {
		add("native-platform", "BLOCKED", nil, "native Windows AMD64 required")
		return r
	}
	add("native-platform", "PASS", number(0), "Windows AMD64 process; physical host not established")
	for _, dir := range []string{"default", "candidate"} {
		n := dir + "-version"
		code, text, e := command(root, out, n, dir+"/hypervelocity.exe", 30*time.Second, "version")
		if e != nil || strings.TrimSpace(text) != revision {
			add(n, "FAIL", number(code), "version launch or identity mismatch")
		} else {
			add(n, "PASS", number(code), revision)
		}
	}
	// Positive default refusal: a normal build must not write the unqualified key.
	probe := filepath.Join(out, "unexpected-default-key")
	code, _, _ := command(root, out, "default-key-refusal", "default/hypervelocity.exe", 30*time.Second, "store-keygen", "-out", probe)
	_, e := os.Stat(probe)
	diagnostic, _ := os.ReadFile(filepath.Join(out, "default-key-refusal.stderr.log"))
	if code == 1 && errors.Is(e, os.ErrNotExist) && strings.Contains(string(diagnostic), "protected store unsupported on this platform") {
		add("default-key-refusal", "PASS", number(code), "unsupported private provisioning refused")
	} else {
		if e == nil {
			os.Remove(probe)
		}
		add("default-key-refusal", "FAIL", number(code), "unexpected key provisioning result")
	}
	tests := []struct {
		name, exe, filter string
		names             []string
	}{
		{"default-storage-refusal", "default/windows-default.test.exe", "^TestWindowsDefaultProtectedFailClosed$", []string{"TestWindowsDefaultProtectedFailClosed"}},
		{"strict-storage", "candidate/windows-storage-candidate.test.exe", "^TestWindowsProtected(Snapshot|ACL|Reparse|Journal|Crash|JournalCrash)$", []string{"TestWindowsProtectedSnapshot", "TestWindowsProtectedACL", "TestWindowsProtectedReparse", "TestWindowsProtectedJournal", "TestWindowsProtectedCrash", "TestWindowsProtectedJournalCrash"}},
		{"integrated-application", "candidate/windows-integrated.test.exe", "^TestWindowsIntegratedCandidate$", []string{"TestWindowsIntegratedCandidate", "TestWindowsIntegratedCandidate/snapshot", "TestWindowsIntegratedCandidate/journal"}},
	}
	for _, t := range tests {
		code, text, e := command(root, out, t.name, t.exe, 21*time.Minute, "-test.v", "-test.run="+t.filter, "-test.timeout=20m", "-test.count=1")
		s, d := classify(text, code, t.names)
		if e != nil && code == 0 {
			s, d = "FAIL", e.Error()
		}
		add(t.name, s, number(code), d)
	}
	for _, n := range []string{"ordinary-user-durability", "physical-power-loss", "native-GUI-and-installer", "separate-OS-principal-signer", "separate-physical-hosts", "production-security"} {
		add(n, "BLOCKED", nil, "outside this strict Windows candidate scope")
	}
	return r
}
func seal(out string, r report) (string, error) {
	b, e := json.MarshalIndent(r, "", "  ")
	if e != nil {
		return "", e
	}
	if e = os.WriteFile(filepath.Join(out, "RESULTS.json"), append(b, '\n'), 0600); e != nil {
		return "", e
	}
	files, e := os.ReadDir(out)
	if e != nil {
		return "", e
	}
	names := []string{}
	for _, f := range files {
		if f.Type().IsRegular() {
			names = append(names, f.Name())
		}
	}
	sort.Strings(names)
	var m strings.Builder
	for _, name := range names {
		h, e := digest(filepath.Join(out, name))
		if e != nil {
			return "", e
		}
		fmt.Fprintf(&m, "%s  %s\n", h, name)
	}
	if e = os.WriteFile(filepath.Join(out, "SHA256SUMS.txt"), []byte(m.String()), 0600); e != nil {
		return "", e
	}
	names = append(names, "SHA256SUMS.txt")
	zpath := out + ".zip"
	f, e := os.OpenFile(zpath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return "", e
	}
	z := zip.NewWriter(f)
	for _, name := range names {
		w, e := z.Create(name)
		if e != nil {
			z.Close()
			f.Close()
			return "", e
		}
		p, e := os.Open(filepath.Join(out, name))
		if e != nil {
			z.Close()
			f.Close()
			return "", e
		}
		_, e = io.Copy(w, p)
		p.Close()
		if e != nil {
			z.Close()
			f.Close()
			return "", e
		}
	}
	return zpath, errors.Join(z.Close(), f.Close())
}
func main() {
	self, e := os.Executable()
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	home, e := os.UserHomeDir()
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	out, e := os.MkdirTemp(home, "HV-WINDOWS-INTEGRATED-RESULTS-")
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	r := execute(filepath.Dir(self), out)
	p, e := seal(out, r)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	fmt.Println("RESULTS ZIP:", p)
	for _, g := range r.Gates {
		if g.Status == "FAIL" {
			os.Exit(1)
		}
	}
	os.Exit(2)
}
