//go:build !linux && !darwin && (!windows || !hvwindowsstorage)

package channel

import "os"

func lockProtected(dir string) (*os.File, error) { return nil, ErrProtectedPlatform }

func openPrivateExisting(path string, writable bool) (*os.File, error) {
	return nil, ErrProtectedPlatform
}

func checkPrivate(path string, dir bool) error        { return ErrProtectedPlatform }
func createPrivateDir(dir string) error               { return ErrProtectedPlatform }
func createPrivateTemp(dir string) (*os.File, error)  { return nil, ErrProtectedPlatform }
func createPrivateFile(path string) (*os.File, error) { return nil, ErrProtectedPlatform }
func replacePrivate(src, dst string) error            { return ErrProtectedPlatform }
func syncPrivateDir(dir string) error                 { return ErrProtectedPlatform }
