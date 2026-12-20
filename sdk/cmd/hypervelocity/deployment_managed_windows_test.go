//go:build windows && hvwindowsstorage && hvwindowsbroker

package main

import "testing"

func TestManagedEndpointDeployment(t *testing.T) {
	bridge := `C:\Eva\hvsignerbridge.exe`
	key := `C:\Private\identity.key`
	unlock := `C:\Private\identity.unlock`
	audit := `C:\Private\audit`
	if e := validateEndpointDeployment(bridge, key, unlock, audit, false); e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct {
		signer, key, unlock, audit string
		memory                     bool
	}{
		{`C:\Eva\eva-signerd.exe`, key, unlock, audit, false}, {bridge, key, unlock, audit, true}, {bridge, `relative`, unlock, audit, false}, {bridge, key, unlock, `\\server\audit`, false}, {bridge, key, unlock, `C:\Private\..\audit`, false},
	} {
		if validateEndpointDeployment(c.signer, c.key, c.unlock, c.audit, c.memory) == nil {
			t.Fatal("invalid managed endpoint accepted", c)
		}
	}
	if run([]string{"keygen"}) == nil {
		t.Fatal("application provisioning accepted")
	}
}
