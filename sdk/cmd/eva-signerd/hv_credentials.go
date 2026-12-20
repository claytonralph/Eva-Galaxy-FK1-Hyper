package main

// HYPERVELOCITY integration-only commands. The canonical signer source and
// FK-1 module remain unchanged in maintenance-B. These commands move identity
// unlock-key handling out of the application process, not into a separate OS
// security principal. A trusted parent directory and executable are required.
import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"vtmlabs.local/evachannel/channel"

	"github.com/umbra-novus-labs/eva-galaxy/evagalaxy"
	"vtmlabs.local/evachannel/internal/privatekey"
)

func hvPrivatePlatform() error {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && !channel.WindowsCredentialCandidate() {
		return errors.New("HV private credential operations require qualified private-file enforcement; unsupported platform")
	}
	return nil
}

func hvReadUnlock(path string) ([]byte, error) { return privatekey.Read(path) }

func hvCheckKeys(args []string, input io.Reader) error {
	fs := flag.NewFlagSet("hv-key-check", flag.ContinueOnError)
	unlock := fs.String("unlock-key", "", "private identity unlock path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *unlock == "" || fs.NArg() != 0 {
		return errors.New("expected -unlock-key and exactly 32 bytes on stdin")
	}
	if err := hvPrivatePlatform(); err != nil {
		return err
	}
	candidate, err := io.ReadAll(io.LimitReader(input, 33))
	defer clear(candidate)
	if err != nil || len(candidate) != 32 {
		return errors.New("invalid channel store key input")
	}
	key, err := hvReadUnlock(*unlock)
	if err != nil {
		return err
	}
	defer clear(key)
	if subtle.ConstantTimeCompare(candidate, key) == 1 {
		return errors.New("identity and channel storage keys must be separate")
	}
	return nil
}

func hvKeygen(args []string) error {
	fs := flag.NewFlagSet("hv-keygen", flag.ContinueOnError)
	name := fs.String("name", "", "new identity prefix")
	unlock := fs.String("unlock-key", "", "independent identity unlock path")
	create := fs.Bool("new-unlock", false, "generate new exclusive unlock file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *unlock == "" || fs.NArg() != 0 {
		return errors.New("expected -name and -unlock-key")
	}
	if err := hvPrivatePlatform(); err != nil {
		return err
	}
	if channel.WindowsCredentialCandidate() {
		for _, d := range []string{filepath.Dir(*name), filepath.Dir(*unlock)} {
			if err := channel.WindowsCredentialDirectory(d); err != nil {
				return err
			}
			if err := channel.WindowsCredentialBarrier(d); err != nil {
				return err
			}
		}
	}
	if *create {
		generate := evagalaxy.GenerateStorageKey
		if channel.WindowsCredentialCandidate() {
			generate = channel.WindowsGenerateCredentialKey
		}
		if err := generate(*unlock); err != nil {
			return err
		}
	}
	// Retain a newly generated unlock file on subsequent error, for private
	// operator inspection; never delete a path that could contain existing data.
	k, err := hvReadUnlock(*unlock)
	if err != nil {
		return err
	}
	clear(k)
	id, err := evagalaxy.GeneratePQIdentity()
	if err != nil {
		return err
	}
	if err = withCredentialOwner(func() error { return id.SaveProtectedNew(*name+".key", *name+".pub", *unlock) }); err != nil {
		return err
	}
	if channel.WindowsCredentialCandidate() {
		for _, p := range []string{*name + ".key", *name + ".pub"} {
			if err := channel.WindowsCredentialFile(p); err != nil {
				return err
			}
		}
		if err := channel.WindowsCredentialBarrier(filepath.Dir(*name)); err != nil {
			return err
		}
	}
	fmt.Printf("Ed25519 SHA-256 %x\nML-DSA-65 SHA-256 %x\n", sha256.Sum256(id.Public()), sha256.Sum256(id.PQPublic()))
	return nil
}
