//go:build windows && hvwindowsstorage && hvwindowsbroker

// hvstagebarrier is an unprivileged adapter for the existing fixed-volume
// durability service. It never opens a raw volume directly or runs elevated.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"vtmlabs.local/evachannel/channel"
)

func run(args []string, barrier func(string) error) error {
	if len(args) != 1 || !filepath.IsAbs(args[0]) || filepath.Clean(args[0]) != args[0] {
		return errors.New("one canonical absolute directory required")
	}
	st, err := os.Lstat(args[0])
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("directory required")
	}
	// WindowsCredentialBarrier calls the existing strict winPath validator,
	// then authenticates the LocalSystem broker and waits for its nonce-bound ACK.
	return barrier(args[0])
}
func main() {
	if err := run(os.Args[1:], channel.WindowsCredentialBarrier); err != nil {
		fmt.Fprintln(os.Stderr, "stage barrier:", err)
		os.Exit(1)
	}
	fmt.Println("HV-STAGE-BARRIER-OK-v1")
}
