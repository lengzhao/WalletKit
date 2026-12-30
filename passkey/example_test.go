package passkey_test

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/internal/virtualauthn"
	"github.com/lengzhao/WalletKit/passkey"
	"github.com/lengzhao/WalletKit/signer/ed25519mem"
)

// A passkey approves the exact signing bytes of one transaction; Guard then
// lets the chain signer sign those bytes once. The virtual authenticator
// stands in for the browser's navigator.credentials calls.
func Example() {
	ctx := context.Background()
	const rp, web = "wallet.example.com", "https://wallet.example.com"
	store := passkey.NewMemStore()
	svc, err := passkey.New(passkey.Config{RPID: rp, RPDisplayName: "WalletKit", RPOrigins: []string{web}}, store)
	if err != nil {
		panic(err)
	}
	userID := []byte("user-0001")
	store.PutUser(passkey.User{ID: userID, Name: "alice", DisplayName: "Alice"})
	device := virtualauthn.New(rp, web)

	// First enrollment: the application has already authenticated the user.
	id, creation, err := svc.BeginRegistration(ctx, userID, nil)
	if err != nil {
		panic(err)
	}
	if _, err := svc.FinishRegistration(ctx, id, device.Create(creation)); err != nil {
		panic(err)
	}

	// The adapter's canonical signing bytes for one transaction.
	signer, pub, err := ed25519mem.New()
	if err != nil {
		panic(err)
	}
	acct := account{ChainID: "demo-1", Address: hex.EncodeToString(pub), Key: pub}
	tx := transfer{To: "bob", Amount: 10, Nonce: 1}
	payload, err := chain{}.SigningBytes(acct, tx)
	if err != nil {
		panic(err)
	}
	intent := passkey.Intent{ChainID: acct.ChainID, Account: acct.Address, Payload: payload, Summary: "Send 10 to bob"}

	user, err := store.User(ctx, userID)
	if err != nil {
		panic(err)
	}
	id, assertion, err := svc.BeginAuthorization(ctx, user, intent)
	if err != nil {
		panic(err)
	}
	auth, err := svc.FinishAuthorization(ctx, id, intent, device.Get(assertion, userID))
	if err != nil {
		panic(err)
	}

	guarded := passkey.Guard[[]byte](signer, auth)

	// A different transaction is refused and does not consume the approval.
	_, err = walletkit.Sign(ctx, chain{}, acct, transfer{To: "bob", Amount: 999, Nonce: 1}, guarded)
	fmt.Println("tampered unauthorized:", errors.Is(err, walletkit.ErrUnauthorized))

	_, err = walletkit.Sign(ctx, chain{}, acct, tx, guarded)
	fmt.Println("approved:", err)

	// The approval is single use, across every Guard sharing the Store.
	_, err = walletkit.Sign(ctx, chain{}, acct, tx, passkey.Guard[[]byte](signer, auth))
	fmt.Println("replay unauthorized:", errors.Is(err, walletkit.ErrUnauthorized))
	// Output:
	// tampered unauthorized: true
	// approved: <nil>
	// replay unauthorized: true
}
