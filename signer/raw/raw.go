// Package raw signs protocol-framed bytes without adding a second domain.
package raw

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"reflect"

	wk "github.com/lengzhao/WalletKit"
	suite "github.com/lengzhao/WalletKit/keystore/ed25519"
	"github.com/lengzhao/WalletKit/signer/ed25519mem"
)

// Key binds a trusted public key to a WalletKit signer for protocols that
// already frame their own messages. It must never add a second domain prefix.
type Key struct {
	PublicKey ed25519.PublicKey
	Signer    wk.Signer[[]byte]
}

type local ed25519.PrivateKey

func (k local) Sign(ctx context.Context, p []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The owner can clear the borrowed key after opening it.
	if _, err := suite.PublicKey(k); err != nil {
		return nil, err
	}
	return ed25519.Sign(ed25519.PrivateKey(k), p), nil
}

// Local borrows the private key for the lifetime of the returned signer.
func Local(key ed25519.PrivateKey) (Key, error) {
	pub, err := suite.PublicKey(key)
	if err != nil {
		return Key{}, err
	}
	return Key{PublicKey: pub.Bytes, Signer: local(key)}, nil
}

type framed struct{}

func (framed) SigningBytes(a wk.Account[ed25519.PublicKey], p []byte) ([]byte, error) {
	if a.ChainID == "" || len(a.Key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid signing account")
	}
	return p, nil
}
func (framed) Verify(a wk.Account[ed25519.PublicKey], p, s []byte) error {
	return ed25519mem.Verify(a.Key, p, s)
}

func missing(s wk.Signer[[]byte]) bool {
	if s == nil {
		return true
	}
	v := reflect.ValueOf(s)
	switch v.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return v.IsNil()
	}
	return false
}

// Sign verifies the exact framed bytes against the expected public key.
func (r Key) Sign(ctx context.Context, chain string, p []byte) ([]byte, error) {
	if missing(r.Signer) {
		return nil, errors.New("missing signer")
	}
	a := wk.Account[ed25519.PublicKey]{ChainID: chain, Key: bytes.Clone(r.PublicKey)}
	sig, err := wk.Sign(ctx, framed{}, a, p, r.Signer)
	if err != nil {
		return nil, err
	}
	return bytes.Clone(sig), nil
}
