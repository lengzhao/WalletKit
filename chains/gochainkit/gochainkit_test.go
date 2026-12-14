package gochainkit_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/chains/gochainkit"

	assetcap "github.com/lengzhao/GoChainKit/cap/asset"
	keycap "github.com/lengzhao/GoChainKit/cap/keystore"
	shardcap "github.com/lengzhao/GoChainKit/cap/shard"
	signcap "github.com/lengzhao/GoChainKit/cap/signer"
	"github.com/lengzhao/GoChainKit/core"
	"github.com/lengzhao/GoChainKit/keystore"
	gcked "github.com/lengzhao/GoChainKit/keystore/ed25519"
	kssigner "github.com/lengzhao/GoChainKit/keystore/signer"
	"github.com/lengzhao/GoChainKit/model/account"
)

// net is a two-shard platform with one account engine per shard: the engine
// is the node's transaction rule set (decode, signature, routing, fees).
type net struct {
	p       *gochainkit.Platform
	engines []*account.Engine
}

var fees = []account.FeeRule{{Transfer: 1, CrossTransfer: 3, GasPrice: 1}, {Transfer: 2, CrossTransfer: 5, GasPrice: 2}}

func newNet(t *testing.T) *net {
	t.Helper()
	pid := sha256.Sum256([]byte("walletkit-test-platform"))
	n := &net{p: &gochainkit.Platform{Platform: hex.EncodeToString(pid[:])}}
	for i := range uint32(2) {
		network := account.ShardNetwork(pid[:], i)
		e, err := account.New(account.Config{
			Network:    network,
			Signatures: gcked.Verifier{},
			Shard:      &account.ShardConfig{Platform: pid[:], ID: i, Count: 2},
			Fees:       account.FeeTable{fees[i]},
		})
		if err != nil {
			t.Fatal(err)
		}
		chain := sha256.Sum256([]byte("chain/" + network))
		if err := e.BindChain(core.ID(chain[:])); err != nil {
			t.Fatal(err)
		}
		n.engines = append(n.engines, e)
		n.p.Shards = append(n.p.Shards, gochainkit.Shard{ID: i, Network: network, Chain: hex.EncodeToString(chain[:]), Fees: fees[i]})
	}
	return n
}

// admit is what a node does with a submission: decode the canonical JSON,
// verify the signature under its own chain and check routing.
func (n *net) admit(shard uint32, data []byte) (core.Transaction, error) {
	return n.engines[shard].DecodeTransaction(data)
}

// keystoreSigner returns a GoChainKit keystore signer over an in-memory store.
func keystoreSigner(t *testing.T) *kssigner.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	store := keystore.NewMemory()
	if err := store.Create(context.Background(), keycap.ID("alice"), priv); err != nil {
		t.Fatal(err)
	}
	s, err := kssigner.New(kssigner.Config{KeyID: "alice"}, kssigner.Deps{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func setup(t *testing.T) (*net, gochainkit.Account, gochainkit.KeystoreSigner) {
	t.Helper()
	n := newNet(t)
	s := keystoreSigner(t)
	a, err := n.p.KeystoreAccount(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	return n, a, gochainkit.KeystoreSigner{S: s}
}

func bob() assetcap.Address { return assetcap.Address(sha256.Sum256([]byte("bob"))) }

func transfer(shard uint32, nonce, fee uint64) gochainkit.Tx {
	return gochainkit.Tx{Kind: account.KindTransfer, Shard: account.ShardID(shard), Nonce: nonce, To: bob(), Amount: 100, Fee: fee}
}

func rawData(t *testing.T, s gochainkit.Signed) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s.Data)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// GoChainKit nodes accept a transaction WalletKit signed for an explicit shard
// with the GoChainKit keystore, under the same transaction ID; the other
// shard routes it back (WrongShardError) instead of executing it.
func TestNodeVerifiesExplicitShardTransaction(t *testing.T) {
	n, a, signer := setup(t)
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		tx   gochainkit.Tx
	}{
		{"transfer on shard 1", transfer(1, 1, 2)},
		{"cross-shard 0 -> 1", gochainkit.Tx{Kind: account.KindXTransfer, Shard: account.ShardID(0), DstShard: account.ShardID(1), Nonce: 1, To: bob(), Amount: 50, Fee: 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signed, err := gochainkit.Sign(ctx, n.p, a, tc.tx, signer)
			if err != nil {
				t.Fatal(err)
			}
			if signed.Shard != *tc.tx.Shard {
				t.Fatalf("signed for shard %d, want %d", signed.Shard, *tc.tx.Shard)
			}
			admitted, err := n.admit(signed.Shard, rawData(t, signed))
			if err != nil {
				t.Fatalf("node rejected: %v", err)
			}
			if got := hex.EncodeToString([]byte(admitted.ID())); got != signed.ID {
				t.Fatalf("node ID %s, wallet ID %s", got, signed.ID)
			}
			if err := n.engines[signed.Shard].ValidateTransaction(ctx, admitted); err != nil {
				t.Fatal(err)
			}
			other := 1 - signed.Shard
			_, err = n.admit(other, rawData(t, signed))
			var wrong *account.WrongShardError
			if !errors.As(err, &wrong) || wrong.Expected != signed.Shard {
				t.Fatalf("shard %d answered %v, want WrongShardError{Expected: %d}", other, err, signed.Shard)
			}
		})
	}
}

// Changing the shard, destination, fee or nonce after signing, or signing
// under another chain's ID, is rejected by the node.
func TestNodeRejectsTampering(t *testing.T) {
	n, a, signer := setup(t)
	ctx := context.Background()
	signed, err := gochainkit.Sign(ctx, n.p, a, gochainkit.Tx{Kind: account.KindXTransfer, Shard: account.ShardID(0), DstShard: account.ShardID(1), Nonce: 4, To: bob(), Amount: 50, Fee: 3}, signer)
	if err != nil {
		t.Fatal(err)
	}
	forge := func(field string, v any) []byte {
		var m map[string]any
		if err := json.Unmarshal(rawData(t, signed), &m); err != nil {
			t.Fatal(err)
		}
		if v == nil {
			delete(m, field)
		} else {
			m[field] = v
		}
		b, _ := json.Marshal(m)
		return b
	}
	for name, c := range map[string]struct {
		shard uint32
		data  []byte
	}{
		"shard changed 0->1":  {1, forge("Shard", 1)},
		"shard dropped":       {0, forge("Shard", nil)},
		"dst shard changed":   {0, forge("DstShard", 0)},
		"dst shard dropped":   {0, forge("DstShard", nil)},
		"fee lowered":         {0, forge("Fee", 2)},
		"fee raised":          {0, forge("Fee", 4)},
		"nonce changed":       {0, forge("Nonce", 5)},
		"amount changed":      {0, forge("Amount", 51)},
		"recipient unchanged": {0, nil}, // control: the original is accepted
	} {
		t.Run(name, func(t *testing.T) {
			if c.data == nil {
				if _, err := n.admit(c.shard, rawData(t, signed)); err != nil {
					t.Fatalf("original rejected: %v", err)
				}
				return
			}
			if _, err := n.admit(c.shard, c.data); err == nil {
				t.Fatal("node accepted a tampered transaction")
			}
		})
	}

	// Signed under shard 1's chain ID but declaring shard 0.
	tx := transfer(0, 1, 1)
	tx.PublicKey = a.Key
	payload, err := tx.SigningPayload()
	if err != nil {
		t.Fatal(err)
	}
	chain1, _ := n.p.Chain(1)
	sig, err := signer.S.Sign(ctx, account.Domain(chain1), payload)
	if err != nil {
		t.Fatal(err)
	}
	tx.Signature = sig
	data, _ := json.Marshal(tx)
	if _, err := n.admit(0, data); err == nil {
		t.Fatal("node accepted a signature under another chain")
	}
	if err := (gochainkit.Adapter{P: n.p}).Verify(a, transfer(0, 1, 1), sig); err == nil {
		t.Fatal("adapter accepted a signature under another chain")
	}
}

type countingSigner struct {
	inner walletkit.Signer[[]byte]
	n     int
}

func (c *countingSigner) Sign(ctx context.Context, p []byte) ([]byte, error) {
	c.n++
	return c.inner.Sign(ctx, p)
}

// Invalid requests fail before the key is used.
func TestRejectedBeforeSigning(t *testing.T) {
	n, a, signer := setup(t)
	other := *n.p
	other.Platform = strings.Repeat("00", 32)
	foreign, _ := other.NewAccount(a.Key)
	_, otherKey, _ := ed25519.GenerateKey(nil)
	for name, c := range map[string]struct {
		a    gochainkit.Account
		tx   gochainkit.Tx
		want string
	}{
		"missing shard":      {a, gochainkit.Tx{Kind: account.KindTransfer, Nonce: 1, To: bob(), Amount: 1, Fee: 9}, "Shard required"},
		"shard out of range": {a, transfer(2, 1, 9), "not in platform"},
		"dst out of range":   {a, gochainkit.Tx{Kind: account.KindXTransfer, Shard: account.ShardID(0), DstShard: account.ShardID(7), Nonce: 1, To: bob(), Amount: 1, Fee: 9}, "DstShard 7"},
		"dst equals shard":   {a, gochainkit.Tx{Kind: account.KindXTransfer, Shard: account.ShardID(0), DstShard: account.ShardID(0), Nonce: 1, To: bob(), Amount: 1, Fee: 9}, "own shard"},
		"fee below shard 1":  {a, transfer(1, 1, 1), "below shard 1 minimum 2"},
		"xfer fee below":     {a, gochainkit.Tx{Kind: account.KindXTransfer, Shard: account.ShardID(0), DstShard: account.ShardID(1), Nonce: 1, To: bob(), Amount: 1, Fee: 2}, "below shard 0 minimum 3"},
		"zero nonce":         {a, transfer(0, 0, 1), "invalid account transaction"},
		"other platform":     {foreign, transfer(0, 1, 1), "is not platform"},
		"address/key differ": {gochainkit.Account{ChainID: a.ChainID, Address: a.Address, Key: otherKey.Public().(ed25519.PublicKey)}, transfer(0, 1, 1), "does not match"},
		"tx key not account": {a, func() gochainkit.Tx {
			t := transfer(0, 1, 1)
			t.PublicKey = otherKey.Public().(ed25519.PublicKey)
			return t
		}(), "not the account key"},
	} {
		t.Run(name, func(t *testing.T) {
			cs := &countingSigner{inner: signer}
			_, err := gochainkit.Sign(context.Background(), n.p, c.a, c.tx, cs)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want error containing %q", err, c.want)
			}
			if cs.n != 0 {
				t.Fatal("signer was called")
			}
		})
	}
}

// The adapter's keystore signer signs only account v3 envelopes.
func TestKeystoreSignerScope(t *testing.T) {
	_, _, signer := setup(t)
	ctx := context.Background()
	if _, err := signer.Sign(ctx, []byte("raw bytes")); err == nil {
		t.Fatal("signed raw bytes")
	}
	env := gochainkit.Envelope
	if _, err := signer.Sign(ctx, env(signcap.Domain{Chain: "c", Purpose: "poa/vote", Version: "1"}, []byte("x"))); err == nil {
		t.Fatal("signed a consensus vote domain")
	}
	if _, err := signer.Sign(ctx, append(env(account.Domain("c"), []byte("x")), 0)); err == nil {
		t.Fatal("accepted trailing bytes")
	}
	if _, err := signer.Sign(ctx, env(account.Domain("c"), []byte("x"))); err != nil {
		t.Fatalf("account domain refused: %v", err)
	}
}

func TestCheckReceipt(t *testing.T) {
	n, a, signer := setup(t)
	signed, err := gochainkit.Sign(context.Background(), n.p, a, transfer(1, 1, 2), signer)
	if err != nil {
		t.Fatal(err)
	}
	good := gochainkit.Receipt{ID: signed.ID, Shard: 1, BlockID: "b", Transfer: true}
	if err := gochainkit.CheckReceipt(signed, good); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]gochainkit.Receipt{
		"other tx":    {ID: strings.Repeat("ab", 32), Shard: 1, BlockID: "b", Transfer: true},
		"other shard": {ID: signed.ID, Shard: 0, BlockID: "b", Transfer: true},
		"no block":    {ID: signed.ID, Shard: 1, Transfer: true},
		"wrong kind":  {ID: signed.ID, Shard: 1, BlockID: "b", Contract: &account.Receipt{}},
	} {
		if err := gochainkit.CheckReceipt(signed, r); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestCheckCrossShardReceipt(t *testing.T) {
	n, a, signer := setup(t)
	tx := gochainkit.Tx{Kind: account.KindXTransfer, Shard: account.ShardID(0), DstShard: account.ShardID(1), Nonce: 1, To: bob(), Amount: 50, Fee: 3}
	signed, err := gochainkit.Sign(context.Background(), n.p, a, tx, signer)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := hex.DecodeString(signed.ID)
	from, _ := gochainkit.ParseAddress(a.Address)
	env := func(mod func(*shardcap.Envelope, *shardcap.Transfer)) gochainkit.Receipt {
		pay := shardcap.Transfer{From: from, To: bob(), Amount: 50}
		m := shardcap.Envelope{Version: shardcap.EnvelopeVersion, Kind: shardcap.KindTransfer, Origin: 0, Dst: 1, NextHop: 1}
		copy(m.OriginTx[:], id)
		mod(&m, &pay)
		m.Payload = pay.Encode()
		return gochainkit.Receipt{ID: signed.ID, Shard: 0, BlockID: "b", Outbound: &m}
	}
	if err := gochainkit.CheckReceipt(signed, env(func(*shardcap.Envelope, *shardcap.Transfer) {})); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]gochainkit.Receipt{
		"no envelope":    {ID: signed.ID, Shard: 0, BlockID: "b", Transfer: true},
		"other origin":   env(func(m *shardcap.Envelope, _ *shardcap.Transfer) { m.Origin = 1 }),
		"other tx":       env(func(m *shardcap.Envelope, _ *shardcap.Transfer) { m.OriginTx[0] ^= 1 }),
		"other dst":      env(func(m *shardcap.Envelope, _ *shardcap.Transfer) { m.Dst = 0 }),
		"other amount":   env(func(_ *shardcap.Envelope, p *shardcap.Transfer) { p.Amount = 49 }),
		"other receiver": env(func(_ *shardcap.Envelope, p *shardcap.Transfer) { p.To[0] ^= 1 }),
	} {
		if err := gochainkit.CheckReceipt(signed, r); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}
