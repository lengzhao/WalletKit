package domain_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"

	wk "github.com/lengzhao/WalletKit"
	cap "github.com/lengzhao/WalletKit/cap/signer"
	suite "github.com/lengzhao/WalletKit/keystore/ed25519"
	"github.com/lengzhao/WalletKit/signer/domain"
)

type wrapped struct {
	cap.Signer[string]
	change func([]byte)
}

func (s wrapped) Sign(ctx context.Context, d cap.Domain[string], p []byte) ([]byte, error) {
	s.change(p)
	return s.Signer.Sign(ctx, d, p)
}

type check struct {
	cap.Verifier[string]
	calls int
}

func (v *check) Verify(ctx context.Context, k cap.PublicKey, d cap.Domain[string], p, s []byte) error {
	v.calls++
	return v.Verifier.Verify(ctx, k, d, p, s)
}
func TestPluginIsolation(t *testing.T) {
	key := suite.Key[string](ed25519.NewKeyFromSeed(make([]byte, 32)))
	defer clear(key)
	v := &check{Verifier: suite.Verifier[string]{}}
	payload := []byte("payload")
	prepare := func(pub []byte) ([]byte, error) { pub[0] ^= 1; return payload, nil }
	d := cap.Domain[string]{Chain: "genesis", Purpose: "account/tx", Version: "1"}
	pub, proof, err := domain.Sign(t.Context(), key, v, d, suite.Algorithm, prepare)
	if err != nil || v.calls != 1 || len(proof) == 0 || !bytes.Equal(pub.Bytes, key[32:]) {
		t.Fatal(err)
	}
	bad := wrapped{key, func(p []byte) { p[0] ^= 1 }}
	_, proof, err = domain.Sign(t.Context(), bad, v, d, suite.Algorithm, prepare)
	if !errors.Is(err, wk.ErrInvalidProof) || proof != nil || v.calls != 2 || string(payload) != "payload" {
		t.Fatal("unverified proof or mutable input", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	_, proof, err = domain.Sign(ctx, wrapped{key, func([]byte) { cancel() }}, v, d, suite.Algorithm, prepare)
	if !errors.Is(err, context.Canceled) || proof != nil || v.calls != 2 {
		t.Fatal("cancellation", err)
	}
}
