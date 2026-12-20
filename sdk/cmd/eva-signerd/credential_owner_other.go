//go:build !windows || !hvwindowsstorage

package main

func withCredentialOwner(write func() error) error { return write() }
