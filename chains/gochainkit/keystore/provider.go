package keystore

import (
	"context"

	gckcap "github.com/lengzhao/GoChainKit/cap/signer"
	"github.com/lengzhao/GoChainKit/core"
	cap "github.com/lengzhao/WalletKit/cap/signer"
)

// FromProvider also works with GoChainKit releases predating the WalletKit
// capability aliases. The provider remains the sole owner of key material.
func FromProvider(s cap.Signer[core.ID]) Signer {
	if s == nil {
		return Signer{}
	}
	return Signer{S: provider{s}}
}

type provider struct{ source cap.Signer[core.ID] }

func (p provider) PublicKey(ctx context.Context) (gckcap.PublicKey, error) {
	key, err := p.source.PublicKey(ctx)
	return gckcap.PublicKey(key), err
}
func (p provider) Sign(ctx context.Context, d gckcap.Domain, payload []byte) ([]byte, error) {
	return p.source.Sign(ctx, cap.Domain[core.ID](d), payload)
}
