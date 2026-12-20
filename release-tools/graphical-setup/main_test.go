package main

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestActualPayloads(t *testing.T) {
	base := os.Getenv("HV_INSTALL_TEST_PAYLOADS")
	if base == "" {
		t.Skip("exact native payload directory not supplied")
	}
	for _, v := range []string{"windows-amd64", "darwin-amd64", "darwin-arm64"} {
		t.Run(v, func(t *testing.T) {
			p := filepath.Join(base, v+".zip")
			z, err := zip.OpenReader(p)
			if err != nil {
				t.Fatal(err)
			}
			defer z.Close()
			kind := strings.Split(v, "-")[0]
			m, err := inventory(&z.Reader, kind)
			if err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(t.TempDir(), "new-install")
			if err := install(root, p, m, kind); err != nil {
				t.Fatal(err)
			}
			if err := install(root, p, m, kind); err == nil {
				t.Fatal("overwrote installation")
			}
			sentinel := filepath.Join(root, "user-file")
			if err := os.WriteFile(sentinel, []byte("preserve"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := uninstall(root, m, kind); err == nil {
				t.Fatal("removed unexpected user data")
			}
			if b, err := os.ReadFile(sentinel); err != nil || string(b) != "preserve" {
				t.Fatal("unexpected file lost")
			}
			os.Remove(sentinel)
			for n, e := range m {
				if e.dir || e.link != "" {
					continue
				}
				f := filepath.Join(root, filepath.FromSlash(n))
				original, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f, []byte("tamper"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := uninstall(root, m, kind); err == nil {
					t.Fatal("removed modified file")
				}
				if err := os.WriteFile(f, original, 0600); err != nil {
					t.Fatal(err)
				}
				break
			}
			if err := verify(root, m, kind); err != nil {
				t.Fatal(err)
			}
			if err := uninstall(root, m, kind); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(root); !os.IsNotExist(err) {
				t.Fatal("install remains")
			}
			t.Logf("%d actual archive entries; install, verify, collision refusal, extra-file and modification refusal, clean uninstall", len(m))
		})
	}
}
