package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"vtmlabs.local/evachannel/channel"
)

func TestBinaryPayload(t *testing.T) {
	for _, n := range []int{0, 1, 257, channel.MaxPayload} {
		data := bytes.Repeat([]byte{0xff}, n)
		b, err := decodePayload(base64.StdEncoding.EncodeToString(data))
		if err != nil || !bytes.Equal(b, data) {
			t.Fatalf("size %d: %v", n, err)
		}
	}
	for _, s := range []string{"!", "AB==", "AA==\n"} {
		if _, err := decodePayload(s); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
	if _, err := decodePayload(base64.StdEncoding.EncodeToString(make([]byte, channel.MaxPayload+1))); !errors.Is(err, channel.ErrTooLarge) {
		t.Fatal(err)
	}
}
func TestReadPayloadFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a file.bin")
	data := []byte{0, 255, 10, 13, 1}
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	b, err := readPayloadFile(p)
	if err != nil || !bytes.Equal(b, data) {
		t.Fatal(err)
	}
	if _, err := readPayloadFile(dir); err == nil {
		t.Fatal("directory accepted")
	}
	link := filepath.Join(dir, "link")
	if os.Symlink(p, link) == nil {
		if _, err := readPayloadFile(link); err == nil {
			t.Fatal("symlink accepted")
		}
	}
	if err := os.Truncate(p, channel.MaxPayload+1); err != nil {
		t.Fatal(err)
	}
	if _, err := readPayloadFile(p); !errors.Is(err, channel.ErrTooLarge) {
		t.Fatal(err)
	}
}
