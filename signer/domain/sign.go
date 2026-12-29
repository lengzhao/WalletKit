// Package domain signs canonical payloads through a replaceable key provider.
package domain

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	wk "github.com/lengzhao/WalletKit"
	cap "github.com/lengzhao/WalletKit/cap/signer"
)

// Sign obtains a public key before preparing the payload. Only a proof
// verified against the original key, domain and payload is returned.
func Sign[C ~string](ctx context.Context, s cap.Signer[C], v cap.Verifier[C], d cap.Domain[C], algorithm string, prepare func([]byte) ([]byte, error)) (cap.PublicKey, []byte, error) {
	var zero cap.PublicKey
	if s == nil || v == nil || prepare == nil || algorithm == "" || d.Chain == "" || d.Purpose == "" || d.Version == "" {
		return zero, nil, errors.New("incomplete signing request")
	}
	if err := ctx.Err(); err != nil {
		return zero, nil, err
	}
	key, err := s.PublicKey(ctx)
	if err != nil {
		return zero, nil, err
	}
	if key.Algorithm != algorithm || len(key.Bytes) == 0 {
		return zero, nil, fmt.Errorf("signing key requires %s", algorithm)
	}
	key.Bytes = bytes.Clone(key.Bytes)
	payload, err := prepare(bytes.Clone(key.Bytes))
	if err != nil {
		return zero, nil, err
	}
	if err = ctx.Err(); err != nil {
		return zero, nil, err
	}
	sig, err := s.Sign(ctx, d, bytes.Clone(payload))
	if err != nil {
		return zero, nil, err
	}
	if err = ctx.Err(); err != nil {
		return zero, nil, err
	}
	sig = bytes.Clone(sig)
	if err = v.Verify(ctx, cap.PublicKey{Algorithm: algorithm, Bytes: bytes.Clone(key.Bytes)}, d, payload, bytes.Clone(sig)); err != nil {
		return zero, nil, fmt.Errorf("%w: %w", wk.ErrInvalidProof, err)
	}
	if err = ctx.Err(); err != nil {
		return zero, nil, err
	}
	return key, sig, nil
}
