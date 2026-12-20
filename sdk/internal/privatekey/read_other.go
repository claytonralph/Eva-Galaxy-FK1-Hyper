//go:build !linux && !darwin && (!windows || !hvwindowsstorage)

package privatekey

import "errors"

func Read(path string) ([]byte, error) {
	return nil, errors.New("private key ACL enforcement unavailable on this platform")
}
