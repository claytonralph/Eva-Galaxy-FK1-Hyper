package main

import (
	"encoding/base64"
	"errors"
	"io"
	"os"
	"strings"
	"vtmlabs.local/evachannel/channel"
)

// A file is one opaque channel message, never a remote path or archive.
// Trusted local file selection is assumed; same-user filesystem races are out of scope.
func readPayloadFile(path string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("file path required")
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("payload must be a regular file")
	}
	if before.Size() > channel.MaxPayload {
		return nil, channel.ErrTooLarge
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, errors.New("payload file changed")
	}
	data, err := io.ReadAll(io.LimitReader(f, channel.MaxPayload+1))
	if err != nil {
		return nil, err
	}
	if len(data) > channel.MaxPayload {
		return nil, channel.ErrTooLarge
	}
	return data, nil
}
func decodePayload(s string) ([]byte, error) {
	if len(s) > base64.StdEncoding.EncodedLen(channel.MaxPayload) {
		return nil, channel.ErrTooLarge
	}
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("invalid base64 payload")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, errors.New("invalid base64 payload")
	}
	if len(b) > channel.MaxPayload {
		return nil, channel.ErrTooLarge
	}
	return b, nil
}
