package solana_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/chains/solana"
	"github.com/lengzhao/WalletKit/internal/virtualauthn"
	"github.com/lengzhao/WalletKit/passkey"
	"github.com/lengzhao/WalletKit/signer/ed25519mem"
)

func newKey(t *testing.T) (*ed25519mem.Signer, solana.PublicKey) {
	t.Helper()
	s, pub, err := ed25519mem.New()
	if err != nil {
		t.Fatal(err)
	}
	return s, solana.PublicKey(pub)
}

func transfer(t *testing.T, v solana.Version, from, to solana.PublicKey, lamports uint64, bh solana.Hash) *solana.Message {
	t.Helper()
	m, err := solana.NewMessage(v, from, bh, []solana.Instruction{solana.Transfer(from, to, lamports)})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAdapterSignAndVerify(t *testing.T) {
	ctx := context.Background()
	ad := solana.Adapter{ChainID: solana.Devnet}
	signer, key := newKey(t)
	_, bob := newKey(t)
	acc := solana.NewAccount(solana.Devnet, key)
	bh := solana.Hash(sha256.Sum256([]byte("bh")))
	for _, v := range []solana.Version{solana.Legacy, solana.V0} {
		m := transfer(t, v, key, bob, 5000, bh)
		sig, err := walletkit.Sign(ctx, ad, acc, m, signer)
		if err != nil {
			t.Fatal(err)
		}
		tx := solana.NewTransaction(m)
		if err := tx.SetSignature(key, sig); err != nil {
			t.Fatal(err)
		}
		if err := tx.Verify(); err != nil {
			t.Fatal(err)
		}

		otherBH := solana.Hash(sha256.Sum256([]byte("other")))
		for name, changed := range map[string]*solana.Message{
			"blockhash": transfer(t, v, key, bob, 5000, otherBH),
			"amount":    transfer(t, v, key, bob, 5001, bh),
			"recipient": transfer(t, v, key, key, 5000, bh),
		} {
			if ad.Verify(acc, changed, sig) == nil {
				t.Fatalf("%v: accepted signature for changed %s", v, name)
			}
		}
		if ad.Verify(solana.NewAccount(solana.Mainnet, key), m, sig) == nil {
			t.Fatal("accepted account on another cluster")
		}
		forged := acc
		forged.Address = bob.String()
		if ad.Verify(forged, m, sig) == nil {
			t.Fatal("accepted address that differs from key")
		}
		// bob is not a signer of this message
		if _, err := ad.SigningBytes(solana.NewAccount(solana.Devnet, bob), m); err == nil {
			t.Fatal("non-signer account accepted")
		}
		// right account, wrong key behind the signer
		other, _ := newKey(t)
		if _, err := walletkit.Sign(ctx, ad, acc, m, other); !errors.Is(err, walletkit.ErrInvalidProof) {
			t.Fatalf("wrong signer: %v", err)
		}
		if err := tx.SetSignature(key, make([]byte, 64)); err == nil {
			t.Fatal("stored invalid signature")
		}
		if err := tx.SetSignature(bob, sig); err == nil {
			t.Fatal("stored signature for non-signer")
		}
	}
}

// fakeWallet signs like Phantom's signTransaction: it returns the whole
// serialized transaction.
func fakeWallet(t *testing.T, key ed25519.PrivateKey, m *solana.Message) []byte {
	t.Helper()
	payload, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	tx := solana.NewTransaction(m)
	pub := solana.PublicKey(key.Public().(ed25519.PublicKey))
	if err := tx.SetSignature(pub, ed25519.Sign(key, payload)); err != nil {
		t.Fatal(err)
	}
	raw, err := tx.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestVerifySigned(t *testing.T) {
	ad := solana.Adapter{ChainID: solana.Devnet}
	_, priv, _ := ed25519.GenerateKey(nil)
	key := solana.PublicKey(priv.Public().(ed25519.PublicKey))
	_, bob := newKey(t)
	acc := solana.NewAccount(solana.Devnet, key)
	bh := solana.Hash{9}
	want := transfer(t, solana.V0, key, bob, 1000, bh)

	tx, err := ad.VerifySigned(acc, want, fakeWallet(t, priv, want))
	if err != nil {
		t.Fatal(err)
	}
	if tx.Verify() != nil {
		t.Fatal("verified transaction is incomplete")
	}

	_, otherPriv, _ := ed25519.GenerateKey(nil)
	tampered := fakeWallet(t, priv, transfer(t, solana.V0, key, bob, 1_000_000, bh))
	wrongKey := fakeWallet(t, priv, want)
	copy(wrongKey[1:65], ed25519.Sign(otherPriv, wrongKey[65:]))
	for name, raw := range map[string][]byte{
		"changed message": tampered,
		"legacy instead":  fakeWallet(t, priv, transfer(t, solana.Legacy, key, bob, 1000, bh)),
		"wrong signer":    wrongKey,
		"garbage":         []byte("not a transaction"),
	} {
		if _, err := ad.VerifySigned(acc, want, raw); !errors.Is(err, walletkit.ErrInvalidProof) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestTextAdapter(t *testing.T) {
	ad := solana.TextAdapter{ChainID: solana.Devnet}
	signer, key := newKey(t)
	acc := solana.NewAccount(solana.Devnet, key)
	sig, err := walletkit.Sign(context.Background(), ad, acc, "Sign in to WalletKit\nnonce: 42", signer)
	if err != nil {
		t.Fatal(err)
	}
	if ad.Verify(acc, "Sign in to WalletKit\nnonce: 43", sig) == nil {
		t.Fatal("accepted changed text")
	}
	m := transfer(t, solana.Legacy, key, key, 1, solana.Hash{1})
	raw, _ := m.Marshal()
	if _, err := ad.SigningBytes(acc, string(raw)); err == nil {
		t.Fatal("text adapter signed a transaction message")
	}
	if _, err := ad.SigningBytes(acc, ""); err == nil {
		t.Fatal("signed empty text")
	}
}

func TestWalletError(t *testing.T) {
	if err := solana.WalletError(4001, "User rejected the request."); !errors.Is(err, walletkit.ErrRejected) {
		t.Fatalf("4001 not rejected: %v", err)
	}
	if err := solana.WalletError(0, "WalletSignTransactionError: User rejected the request."); !errors.Is(err, walletkit.ErrRejected) {
		t.Fatalf("rejection message not classified: %v", err)
	}
	if err := solana.WalletError(-32603, "Internal error"); errors.Is(err, walletkit.ErrRejected) {
		t.Fatal("internal error classified as rejection")
	}
}

// TestPasskeyGuard composes a passkey approval with a Solana transfer: the
// approval covers the exact message bytes and cannot be reused for another.
func TestPasskeyGuard(t *testing.T) {
	ctx := context.Background()
	const rpID, origin = "wallet.example.com", "https://wallet.example.com"
	store := passkey.NewMemStore()
	svc, err := passkey.New(passkey.Config{RPID: rpID, RPDisplayName: "WalletKit", RPOrigins: []string{origin}, Now: func() time.Time { return time.Unix(1_800_000_000, 0) }}, store)
	if err != nil {
		t.Fatal(err)
	}
	userID := []byte("user-1")
	store.PutUser(passkey.User{ID: userID, Name: "alice", DisplayName: "Alice"})
	user := func() *passkey.User { u, _ := store.User(ctx, userID); return u }
	auth := virtualauthn.New(rpID, origin)
	id, opts, err := svc.BeginRegistration(ctx, userID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FinishRegistration(ctx, id, auth.Create(opts)); err != nil {
		t.Fatal(err)
	}

	ad := solana.Adapter{ChainID: solana.Devnet}
	signer, key := newKey(t)
	_, bob := newKey(t)
	acc := solana.NewAccount(solana.Devnet, key)
	approved := transfer(t, solana.V0, key, bob, 1000, solana.Hash{7})
	payload, err := ad.SigningBytes(acc, approved)
	if err != nil {
		t.Fatal(err)
	}
	intent := passkey.Intent{ChainID: acc.ChainID, Account: acc.Address, Payload: payload, Summary: "Send 1000 lamports to " + bob.String()}
	id, aopts, err := svc.BeginAuthorization(ctx, user(), intent)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := svc.FinishAuthorization(ctx, id, intent, auth.Get(aopts, userID))
	if err != nil {
		t.Fatal(err)
	}

	bigger := transfer(t, solana.V0, key, bob, 1_000_000, solana.Hash{7})
	if _, err := walletkit.Sign(ctx, ad, acc, bigger, passkey.Guard(signer, approval)); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("guard signed a different message: %v", err)
	}
	guard := passkey.Guard(signer, approval)
	if _, err := walletkit.Sign(ctx, ad, acc, approved, guard); err != nil {
		t.Fatal(err)
	}
	if _, err := walletkit.Sign(ctx, ad, acc, approved, guard); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("approval reused: %v", err)
	}
}
