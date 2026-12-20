//go:build !windows || !hvwindowsstorage || !hvwindowsbroker

package main

import (
	"errors"
	"os"
)

const managedWindows = false
const deploymentMode = "local-signer"

func validateEndpointDeployment(signer, key, unlock, audit string, memory bool) error {
	ad, err := os.Lstat(audit)
	if err != nil || !ad.IsDir() {
		return errors.New("existing audit directory required")
	}
	return nil
}
