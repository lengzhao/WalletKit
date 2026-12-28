//go:build spccontracts

package main

import (
	"github.com/lengzhao/GoChainKit/cap/asset"
	query "github.com/lengzhao/GoChainKit/cap/query/account"
	account "github.com/lengzhao/GoChainKit/wallet/account"
	"github.com/lengzhao/WalletKit/internal/virtualauthn"
	"testing"
)

func TestGCKPaymentDisplay(t *testing.T) {
	a := virtualauthn.New("localhost", origin)
	pub, err := a.Key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	platform := query.Platform{ShardCount: 1, Shards: []query.PlatformShard{{ID: 1, Network: "root", Chain: "01"}}}
	pay, err := account.PrepareSPC(&platform, 1, 1, pub, asset.Address{2}, asset.Units(123))
	if err != nil || pay.InstrumentName != "GCK · fee "+pay.Fee.Coins()+" GCK" {
		t.Fatal(pay.InstrumentName, err)
	}
}
