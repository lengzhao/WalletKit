package passkey

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"

	walletkit "github.com/lengzhao/WalletKit"
)

// Guard returns a signer that signs only the payload approved by auth, and
// only once: auth is consumed in the Store by the first matching signature,
// across every Guard, goroutine and process sharing that Store. Pass it to walletkit.Sign in place of the chain signer.
func Guard[P any](inner walletkit.Signer[P], auth *Authorization) walletkit.Signer[P] {
	return &guard[P]{inner: inner, auth: auth}
}

type guard[P any] struct {
	inner walletkit.Signer[P]
	auth  *Authorization
}

func (g *guard[P]) Sign(ctx context.Context, payload []byte) (P, error) {
	var zero P
	if g.auth == nil {
		return zero, fmt.Errorf("%w: authorization missing", walletkit.ErrUnauthorized)
	}
	h := sha256.Sum256(payload)
	if subtle.ConstantTimeCompare(h[:], g.auth.PayloadHash[:]) != 1 {
		return zero, fmt.Errorf("%w: payload differs from approved transaction", walletkit.ErrUnauthorized)
	}
	if err := g.auth.use(ctx); err != nil {
		return zero, err
	}
	return g.inner.Sign(ctx, payload)
}
