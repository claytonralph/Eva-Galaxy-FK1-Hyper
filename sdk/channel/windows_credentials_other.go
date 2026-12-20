//go:build !windows || !hvwindowsstorage

package channel

func WindowsCredentialCandidate() bool                { return false }
func WindowsCredentialDirectory(string) error         { return ErrProtectedPlatform }
func WindowsCreateCredentialDirectory(string) error   { return ErrProtectedPlatform }
func WindowsCredentialFile(string) error              { return ErrProtectedPlatform }
func WindowsReadCredentialKey(string) ([]byte, error) { return nil, ErrProtectedPlatform }
func WindowsGenerateCredentialKey(string) error       { return ErrProtectedPlatform }
func WindowsCredentialBarrier(string) error           { return ErrProtectedPlatform }
