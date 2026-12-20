//go:build windows && hvwindowsstorage

package privatekey

import "vtmlabs.local/evachannel/channel"

func Read(path string) ([]byte, error) { return channel.WindowsReadCredentialKey(path) }
