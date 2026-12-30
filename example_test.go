package walletkit_test

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/signer/ed25519mem"
)

// note is a toy transaction for a toy chain. Real adapters use the chain's own
// encoding and domain separation.
type note struct{ Text string }

type noteChain struct{}

func (noteChain) SigningBytes(a walletkit.Account[ed25519.PublicKey], n note) ([]byte, error) {
	if a.ChainID != "example:notes" || a.Address != hex.EncodeToString(a.Key) {
		return nil, errors.New("unsupported account")
	}
	if n.Text == "" {
		return nil, errors.New("empty note")
	}
	return []byte("example/note/v1\x00" + a.Address + "\x00" + n.Text), nil
}

func (c noteChain) Verify(a walletkit.Account[ed25519.PublicKey], n note, sig []byte) error {
	b, err := c.SigningBytes(a, n)
	if err != nil {
		return err
	}
	return ed25519mem.Verify(a.Key, b, sig) // Sign wraps failures in ErrInvalidProof
}

// Sign prepares the adapter's signing bytes, asks the signer for a proof and
// verifies it before returning. It never broadcasts.
func ExampleSign() {
	signer, pub, err := ed25519mem.New()
	if err != nil {
		panic(err)
	}
	acct := walletkit.Account[ed25519.PublicKey]{ChainID: "example:notes", Address: hex.EncodeToString(pub), Key: pub}

	sig, err := walletkit.Sign(context.Background(), noteChain{}, acct, note{Text: "hello"}, signer)
	fmt.Println(len(sig), err)

	// A signer that holds a different key fails local verification.
	other, _, err := ed25519mem.New()
	if err != nil {
		panic(err)
	}
	_, err = walletkit.Sign(context.Background(), noteChain{}, acct, note{Text: "hello"}, other)
	fmt.Println(errors.Is(err, walletkit.ErrInvalidProof))
	// Output:
	// 64 <nil>
	// true
}
