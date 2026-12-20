// SPDX-License-Identifier: Apache-2.0
//go:build go1.27

package evagalaxy

import (
	"bytes"
	"testing"
	"github.com/umbra-novus-labs/eva-galaxy/fk1"
)

func TestLockSignerTLSRolePolicy(t *testing.T){
	msg:=append(bytes.Repeat([]byte{32},64),[]byte("TLS 1.3, client CertificateVerify")...)
	msg=append(msg,0)
	msg=append(msg,make([]byte,32)...)
	if !checkTLSVerify(fk1.Client,msg)||checkTLSVerify(fk1.Server,msg)||checkTLSVerify(fk1.Client,msg[:len(msg)-1]){
		t.Fatal("TLS role or size policy")
	}
}
