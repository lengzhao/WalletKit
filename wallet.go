// Package walletkit connects typed chain transactions to independent signers.
package walletkit

import (
	"context"
	"errors"
	"fmt"
)

// Errors shared by adapters, signers and authorizers. Wrap them with %w so
// callers can classify failures with errors.Is.
var (
	// ErrRejected means the user or an external wallet declined to sign.
	ErrRejected = errors.New("walletkit: request rejected")
	// ErrUnauthorized means a required authorization is missing, expired,
	// already used or bound to different signing bytes.
	ErrUnauthorized = errors.New("walletkit: not authorized")
	// ErrInvalidProof means a returned signature or assertion failed verification.
	ErrInvalidProof = errors.New("walletkit: invalid proof")
)

// Account binds a chain address to a trusted verification key.
// K can also be a credential descriptor or a multisig policy.
type Account[K any] struct {
	ChainID string
	Address string
	Key     K
}

// Signer owns access to signing material. P may be a structured assertion.
type Signer[P any] interface {
	Sign(ctx context.Context, payload []byte) (P, error)
}

// Adapter defines canonical signing bytes and verifies against the expected
// account. SigningBytes must reject unsupported chains and invalid transactions.
// Verify must derive the payload independently and check account authorization.
type Adapter[T, K, P any] interface {
	SigningBytes(Account[K], T) ([]byte, error)
	Verify(Account[K], T, P) error
}

// Sign returns a proof only after local verification. It never broadcasts.
// Callers must keep the account and transaction immutable during this call.
func Sign[T, K, P any](ctx context.Context, adapter Adapter[T, K, P], account Account[K], tx T, signer Signer[P]) (P, error) {
	var zero P
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	payload, err := adapter.SigningBytes(account, tx)
	if err != nil {
		return zero, fmt.Errorf("prepare transaction: %w", err)
	}
	if len(payload) == 0 {
		return zero, fmt.Errorf("empty signing payload")
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	proof, err := signer.Sign(ctx, append([]byte(nil), payload...))
	if err != nil {
		return zero, fmt.Errorf("sign transaction: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if err := adapter.Verify(account, tx, proof); err != nil {
		return zero, fmt.Errorf("%w: %w", ErrInvalidProof, err)
	}
	return proof, nil
}
