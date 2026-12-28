// Package wallettest provides offline checks for WalletKit adapters and signers.
package wallettest

import (
	"context"
	"errors"
	"testing"

	walletkit "github.com/lengzhao/WalletKit"
)

// CheckAdapter needs a reusable test signer, a valid transaction, a foreign
// account and a proof known to be invalid for this transaction.
func CheckAdapter[T, K, P any](t *testing.T, ad walletkit.Adapter[T, K, P], signer walletkit.Signer[P], account, foreign walletkit.Account[K], tx T, invalid P) {
	t.Helper()
	proof, err := walletkit.Sign(t.Context(), ad, account, tx, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err = ad.Verify(account, tx, proof); err != nil {
		t.Fatal(err)
	}
	if _, err = ad.SigningBytes(foreign, tx); err == nil {
		t.Error("accepted foreign account")
	}
	if ad.Verify(foreign, tx, proof) == nil {
		t.Error("verified proof for foreign account")
	}
	if ad.Verify(account, tx, invalid) == nil {
		t.Error("accepted invalid proof")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = walletkit.Sign(ctx, ad, account, tx, signer); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled signing: %v", err)
	}
}
