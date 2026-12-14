package solana_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/chains/solana"
)

// Devnet integration tests talk to a real cluster and are off by default.
//
//	WALLETKIT_SOLANA_DEVNET=1             simulate signed legacy and v0 transfers (no funds needed)
//	WALLETKIT_SOLANA_DEVNET_KEY=<secret>  also broadcast and confirm self-transfers from a funded
//	                                      account; base58 64-byte secret (Phantom export) or JSON
//	                                      byte array (solana-keygen file content)
//	WALLETKIT_SOLANA_RPC=<url>            override https://api.devnet.solana.com
func devnet(t *testing.T) *solana.Client {
	t.Helper()
	if os.Getenv("WALLETKIT_SOLANA_DEVNET") == "" && os.Getenv("WALLETKIT_SOLANA_DEVNET_KEY") == "" {
		t.Skip("set WALLETKIT_SOLANA_DEVNET=1 to run devnet integration tests")
	}
	url := os.Getenv("WALLETKIT_SOLANA_RPC")
	if url == "" {
		url = solana.DevnetRPC
	}
	c := solana.NewClient(url)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	id, err := c.ChainID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if id != solana.Devnet {
		t.Fatalf("endpoint %s is %s, not devnet", url, id)
	}
	return c
}

type keySigner ed25519.PrivateKey

func (k keySigner) Sign(ctx context.Context, payload []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return ed25519.Sign(ed25519.PrivateKey(k), payload), nil
}

func signFor(t *testing.T, ctx context.Context, priv ed25519.PrivateKey, m *solana.Message) *solana.Transaction {
	t.Helper()
	key := solana.PublicKey(priv.Public().(ed25519.PublicKey))
	sig, err := walletkit.Sign(ctx, solana.Adapter{ChainID: solana.Devnet}, solana.NewAccount(solana.Devnet, key), m, keySigner(priv))
	if err != nil {
		t.Fatal(err)
	}
	tx := solana.NewTransaction(m)
	if err := tx.SetSignature(key, sig); err != nil {
		t.Fatal(err)
	}
	return tx
}

// TestDevnetSimulate proves the cluster accepts our encoding and signatures
// (simulation runs with sigVerify): an unfunded payer fails only at fee
// collection, and an unknown blockhash is refused.
func TestDevnetSimulate(t *testing.T) {
	c := devnet(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, priv, _ := ed25519.GenerateKey(nil)
	key := solana.PublicKey(priv.Public().(ed25519.PublicKey))
	bh, _, err := c.LatestBlockhash(ctx, solana.Confirmed)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := c.IsBlockhashValid(ctx, bh, solana.Confirmed); err != nil || !ok {
		t.Fatalf("fresh blockhash invalid: %v", err)
	}
	for _, v := range []solana.Version{solana.Legacy, solana.V0} {
		tx := signFor(t, ctx, priv, transfer(t, v, key, solana.PublicKey{1}, 1000, bh))
		sim, err := c.Simulate(ctx, tx)
		if err != nil {
			t.Fatalf("%v: %v", v, err)
		}
		// Signature and blockhash checks passed; only the fee payer is missing.
		if !bytes.Contains(sim.Err, []byte("InvalidAccountForFee")) && !bytes.Contains(sim.Err, []byte("AccountNotFound")) {
			t.Fatalf("%v: want unfunded-payer error, got %s", v, sim.Err)
		}

		stale := signFor(t, ctx, priv, transfer(t, v, key, solana.PublicKey{1}, 1000, solana.Hash{1}))
		if sim, err := c.Simulate(ctx, stale); err != nil || !bytes.Contains(sim.Err, []byte("BlockhashNotFound")) {
			t.Fatalf("%v: unknown blockhash: %+v %v", v, sim, err)
		}
	}
}

func devnetKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	s := strings.TrimSpace(os.Getenv("WALLETKIT_SOLANA_DEVNET_KEY"))
	if s == "" {
		t.Skip("set WALLETKIT_SOLANA_DEVNET_KEY to broadcast on devnet")
	}
	var raw []byte
	if strings.HasPrefix(s, "[") {
		if err := json.Unmarshal([]byte(s), &raw); err != nil {
			t.Fatal("WALLETKIT_SOLANA_DEVNET_KEY: bad JSON byte array")
		}
	} else {
		k, err := solana.ParseSecretKey(s)
		if err != nil {
			t.Fatal("WALLETKIT_SOLANA_DEVNET_KEY: ", err)
		}
		raw = k
	}
	if len(raw) != ed25519.PrivateKeySize {
		t.Fatal("WALLETKIT_SOLANA_DEVNET_KEY: want 64 bytes")
	}
	priv := ed25519.NewKeyFromSeed(raw[:32])
	if !bytes.Equal(priv, raw) {
		t.Fatal("WALLETKIT_SOLANA_DEVNET_KEY: public half does not match seed")
	}
	return priv
}

// TestDevnetBroadcast sends a 1000-lamport self-transfer per message version
// and waits for confirmation. Each costs the 5000-lamport fee.
func TestDevnetBroadcast(t *testing.T) {
	c := devnet(t)
	priv := devnetKey(t)
	key := solana.PublicKey(priv.Public().(ed25519.PublicKey))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	bal, err := c.Balance(ctx, key, solana.Confirmed)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("payer %s balance %d lamports", key, bal)
	for _, v := range []solana.Version{solana.Legacy, solana.V0} {
		bh, last, err := c.LatestBlockhash(ctx, solana.Confirmed)
		if err != nil {
			t.Fatal(err)
		}
		tx := signFor(t, ctx, priv, transfer(t, v, key, key, 1000, bh))
		sig, err := c.Send(ctx, tx)
		if err != nil {
			t.Fatalf("%v: %v", v, err)
		}
		st, err := c.WaitForConfirmation(ctx, sig, solana.Confirmed, last)
		if err != nil {
			var txErr *solana.TxError
			if errors.As(err, &txErr) {
				t.Fatalf("%v: %s failed on chain: %v", v, sig, err)
			}
			t.Fatalf("%v: %s: %v", v, sig, err)
		}
		t.Logf("%v transfer %s confirmed in slot %d: https://explorer.solana.com/tx/%s?cluster=devnet", v, sig, st.Slot, sig)
	}
}
