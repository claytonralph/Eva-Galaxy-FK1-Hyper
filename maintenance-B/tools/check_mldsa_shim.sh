#!/usr/bin/env bash
# Type-checks and exercises evagalaxy/mldsa_go127.go on a Go toolchain older
# than 1.27 by substituting crypto/mldsa with a functional stand-in that has
# the DOCUMENTED Go 1.27 API (pkg.go.dev/crypto/mldsa): same names, signatures
# and sizes, Ed25519 inside. It proves the integration code compiles against
# that API and runs end to end; it does NOT test ML-DSA itself. With Go 1.27+
# simply run `go test ./...`: the real file is then compiled in.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
cp -r "$root"/. "$tmp"
mkdir -p "$tmp/internal/fakemldsa"
cat > "$tmp/internal/fakemldsa/fake.go" <<'EOF'
package fakemldsa

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
)

type Parameters struct{ name string }

func MLDSA65() Parameters { return Parameters{"ML-DSA-65"} }

const (
	PrivateKeySize       = 32
	MLDSA65PublicKeySize = 1952
	MLDSA65SignatureSize = 3309
)

type Options struct{ Context string }

func (opts *Options) HashFunc() crypto.Hash { return 0 }

type PrivateKey struct {
	seed []byte
	k    ed25519.PrivateKey
}
type PublicKey struct{ b []byte }

func GenerateKey(params Parameters) (*PrivateKey, error) {
	s := make([]byte, PrivateKeySize)
	rand.Read(s)
	return NewPrivateKey(params, s)
}
func NewPrivateKey(params Parameters, seed []byte) (*PrivateKey, error) {
	if len(seed) != PrivateKeySize {
		return nil, errors.New("bad seed")
	}
	return &PrivateKey{seed: append([]byte(nil), seed...), k: ed25519.NewKeyFromSeed(seed)}, nil
}
func NewPublicKey(params Parameters, encoding []byte) (*PublicKey, error) {
	if len(encoding) != MLDSA65PublicKeySize {
		return nil, errors.New("bad public key")
	}
	return &PublicKey{append([]byte(nil), encoding...)}, nil
}
func ctxMsg(opts crypto.SignerOpts, m []byte) []byte {
	c := ""
	if o, ok := opts.(*Options); ok && o != nil {
		c = o.Context
	}
	return append(append([]byte{byte(len(c))}, c...), m...)
}
func (sk *PrivateKey) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	return sk.SignDeterministic(message, opts)
}
func (sk *PrivateKey) SignDeterministic(message []byte, opts crypto.SignerOpts) ([]byte, error) {
	sig := make([]byte, MLDSA65SignatureSize)
	copy(sig, ed25519.Sign(sk.k, ctxMsg(opts, message)))
	return sig, nil
}
func Verify(pk *PublicKey, message, signature []byte, opts *Options) error {
	if len(signature) != MLDSA65SignatureSize ||
		!ed25519.Verify(pk.b[:32], ctxMsg(opts, message), signature[:64]) {
		return errors.New("invalid signature")
	}
	return nil
}
func (pk *PublicKey) Bytes() []byte { return pk.b }
func (sk *PrivateKey) Bytes() []byte { return sk.seed }
func (sk *PrivateKey) PublicKey() *PublicKey {
	b := make([]byte, MLDSA65PublicKeySize)
	copy(b, sk.k.Public().(ed25519.PublicKey))
	return &PublicKey{b}
}
EOF
f="$tmp/evagalaxy/mldsa_go127.go"
sed -i 's#^//go:build go1.27#//go:build ignore_tag_for_shim || !ignore_tag_for_shim#; s#"crypto/mldsa"#mldsa "github.com/umbra-novus-labs/eva-galaxy/internal/fakemldsa"#' "$f"
cat > "$tmp/evagalaxy/shim_test.go" <<'EOF'
package evagalaxy

import "testing"

func TestShimRealMLDSAFile(t *testing.T) {
	if PQScheme() != "mldsa65" {
		t.Fatalf("scheme %q: mldsa_go127.go not compiled in", PQScheme())
	}
	s, c := ids(t, true)
	if len(s.PQPublic()) != 1952 {
		t.Fatal("public key size")
	}
	cli, srv := pipePair(t, fastCfg(c, s), fastCfg(s, c), nil)
	if p := cli.Stats().Profile; p != "eva-galaxy/0.2+mldsa65" {
		t.Fatalf("profile %q", p)
	}
	go func() {
		for {
			m, err := srv.Recv()
			if err != nil {
				return
			}
			srv.Send(m.Data)
		}
	}()
	for i := 0; i < 3; i++ {
		cli.Send([]byte("x"))
		cli.Rekey()
		if _, err := cli.Recv(); err != nil {
			t.Fatal(err)
		}
	}
}
EOF
cd "$tmp" && go vet ./evagalaxy/ && go test -count=1 ./evagalaxy/
