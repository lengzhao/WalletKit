// Package spc manages native device payment confirmations. The chain defines
// the canonical display, challenge, wire encoding and proof validation.
package spc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
)

type Assertion struct{ AuthenticatorData, ClientDataJSON, Signature []byte }
type SPCDisplay struct {
	Challenge                                                  []byte
	PayeeName, Currency, Value, InstrumentName, InstrumentIcon string
}

// VerifySignature checks only the ES256 signature. The chain must separately
// validate the origin, RP, flags, transaction challenge and payment fields.
func (a Assertion) VerifySignature(pub []byte) error {
	clientHash := sha256.Sum256(a.ClientDataJSON)
	digest := sha256.Sum256(append(bytes.Clone(a.AuthenticatorData), clientHash[:]...))
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), pub)
	if err != nil || !ecdsa.VerifyASN1(key, digest[:], a.Signature) {
		return errors.New("invalid SPC signature")
	}
	return nil
}

// Device supplies a payment assertion, never an ordinary login or private key.
type Device interface {
	Confirm(context.Context, SPCDisplay) (Assertion, error)
}

type Transaction[T any, C ~string] interface {
	Clone() T
	SPC(C) (SPCDisplay, error)
}

// Payment keeps a private transaction snapshot. The exported fields are
// for presentation only. The chain adapter verifies each proof before sealing.
type Payment[T Transaction[T, C], C ~string, F, R any] struct {
	SPCDisplay
	Fee   F
	tx    T
	chain C
	seal  func(T, C, Assertion) (R, error)
}

func Prepare[T Transaction[T, C], C ~string, F, R any](tx T, chain C, fee F, seal func(T, C, Assertion) (R, error)) (Payment[T, C, F, R], error) {
	var zero Payment[T, C, F, R]
	if chain == "" || seal == nil {
		return zero, errors.New("missing SPC chain or proof adapter")
	}
	tx = tx.Clone()
	d, err := tx.SPC(chain)
	if err != nil {
		return zero, err
	}
	d.Challenge = bytes.Clone(d.Challenge)
	return Payment[T, C, F, R]{SPCDisplay: d, Fee: fee, tx: tx, chain: chain, seal: seal}, nil
}
func (p Payment[T, C, F, R]) Transaction() T { return p.tx.Clone() }

// Finish accepts a browser response after an asynchronous device prompt.
func (p Payment[T, C, F, R]) Finish(auth, client, sig []byte) (R, error) {
	var zero R
	if p.seal == nil {
		return zero, errors.New("unprepared SPC payment")
	}
	return p.seal(p.tx.Clone(), p.chain, Assertion{bytes.Clone(auth), bytes.Clone(client), bytes.Clone(sig)})
}

// Sign is the synchronous device path. Cancellation never falls back to
// another credential, provider or signing method.
func (p Payment[T, C, F, R]) Sign(ctx context.Context, dev Device) (R, error) {
	var zero R
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if dev == nil || p.seal == nil {
		return zero, errors.New("SPC device and prepared payment required")
	}
	d, err := p.tx.Clone().SPC(p.chain)
	if err != nil {
		return zero, err
	}
	a, err := dev.Confirm(ctx, d)
	if err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	result, err := p.Finish(a.AuthenticatorData, a.ClientDataJSON, a.Signature)
	if err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	return result, nil
}
