// Command transfer signs a fictional transfer offline. No funds are moved.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"

	wallet "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/signer/ed25519mem"
)

type account = wallet.Account[ed25519.PublicKey]
type transfer struct {
	To     string
	Amount uint64
	Nonce  uint64
}
type demoChain struct{}

func (demoChain) SigningBytes(a account, t transfer) ([]byte, error) {
	if a.ChainID != "demo-1" || len(a.Key) != ed25519.PublicKeySize || a.Address != hex.EncodeToString(a.Key) {
		return nil, errors.New("invalid demo account")
	}
	if (t.To != "bob" && t.To != "alice") || t.Amount == 0 {
		return nil, errors.New("invalid demo transfer")
	}
	return json.Marshal(struct {
		Domain, ChainID, From string
		Transfer              transfer
	}{"walletkit/demo/transfer/v1", a.ChainID, a.Address, t})
}

func (d demoChain) Verify(a account, t transfer, p []byte) error {
	b, err := d.SigningBytes(a, t)
	if err != nil {
		return err
	}
	return ed25519mem.Verify(a.Key, b, p)
}

func main() {
	signer, key, err := ed25519mem.New()
	if err != nil {
		log.Fatal(err)
	}
	a := account{ChainID: "demo-1", Address: hex.EncodeToString(key), Key: key}
	tx := transfer{To: "bob", Amount: 10, Nonce: 1}
	proof, err := wallet.Sign(context.Background(), demoChain{}, a, tx, signer)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Verified offline: %d units to %s (%d signature bytes)\n", tx.Amount, tx.To, len(proof))
}
