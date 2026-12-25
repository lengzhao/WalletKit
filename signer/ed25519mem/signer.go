// Package ed25519mem provides ephemeral keys for tests and examples.
package ed25519mem

import (
	"context"
	"crypto/ed25519"
	"errors"
)

// Signer holds an ephemeral key. Use New to create one.
type Signer struct{ key ed25519.PrivateKey }

// New generates an ephemeral key pair. The private key is never exported.
func New() (*Signer, ed25519.PublicKey, error) {
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}
	return &Signer{key}, pub, nil
}

// Sign signs payload with Ed25519. It implements walletkit.Signer[[]byte].
func (s *Signer) Sign(ctx context.Context, payload []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || len(s.key) != ed25519.PrivateKeySize {
		return nil, errors.New("uninitialized signer")
	}
	return ed25519.Sign(s.key, payload), nil
}

// Verify checks an Ed25519 signature produced by Signer.
func Verify(pub ed25519.PublicKey, payload, signature []byte) error {
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, payload, signature) {
		return errors.New("invalid Ed25519 proof")
	}
	return nil
}
