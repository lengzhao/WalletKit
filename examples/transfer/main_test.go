package main

import (
	"context"
	"encoding/hex"
	"testing"

	wallet "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/signer/ed25519mem"
	"github.com/lengzhao/WalletKit/wallettest"
)

func TestTransfer(t *testing.T) {
	s, key, err := ed25519mem.New()
	if err != nil {
		t.Fatal(err)
	}
	a := account{ChainID: "demo-1", Address: hex.EncodeToString(key), Key: key}
	tx := transfer{"bob", 10, 1}
	d := demoChain{}
	foreign := a
	foreign.ChainID = "foreign"
	wallettest.CheckAdapter(t, d, s, a, foreign, tx, []byte(nil))
	p, err := wallet.Sign(context.Background(), d, a, tx, s)
	if err != nil {
		t.Fatal(err)
	}
	for _, changed := range []transfer{{"alice", 10, 1}, {"bob", 11, 1}, {"bob", 10, 2}} {
		if d.Verify(a, changed, p) == nil {
			t.Fatalf("accepted changed tx %+v", changed)
		}
	}
	other, _, err := ed25519mem.New()
	if err != nil {
		t.Fatal(err)
	}
	if proof, err := wallet.Sign(context.Background(), d, a, tx, other); err == nil || proof != nil {
		t.Fatal("accepted wrong key")
	}
	a.ChainID = "demo-2"
	if d.Verify(a, tx, p) == nil {
		t.Fatal("accepted wrong chain")
	}
}
