package gochainkit_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/chains/gochainkit"
	"github.com/lengzhao/WalletKit/internal/virtualauthn"
	"github.com/lengzhao/WalletKit/passkey"

	keycap "github.com/lengzhao/GoChainKit/cap/keystore"
	"github.com/lengzhao/GoChainKit/keystore"
	"github.com/lengzhao/GoChainKit/keystore/secret"
	kssigner "github.com/lengzhao/GoChainKit/keystore/signer"
	"github.com/lengzhao/GoChainKit/model/account"
)

// TestLiveNetwork drives a running GoChainKit sharded network (see
// scripts/gochainkit-e2e.sh): explicit-shard transfers signed with the
// encrypted GoChainKit keystore, node-side verification on submission,
// receipts and balances, tampered submissions rejected by the nodes, and a
// passkey-approved transfer. Skipped unless WALLETKIT_GCK_GATEWAY is set.
//
//	WALLETKIT_GCK_GATEWAY   gateway URL, e.g. http://127.0.0.1:47999
//	WALLETKIT_GCK_KEYSTORE  encrypted keystore directory holding a funded key
//	WALLETKIT_GCK_KEY       key ID (default account-000)
//	GOCHAINKIT_KEYSTORE_PASSWORD  keystore passphrase
//	WALLETKIT_GCK_S6        1: require the S6 transfer query and wait for a
//	                        final credit of the cross-shard transfer
func TestLiveNetwork(t *testing.T) {
	base := os.Getenv("WALLETKIT_GCK_GATEWAY")
	if base == "" {
		t.Skip("WALLETKIT_GCK_GATEWAY not set; run scripts/gochainkit-e2e.sh")
	}
	keyID := os.Getenv("WALLETKIT_GCK_KEY")
	if keyID == "" {
		keyID = "account-000"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	gw := &gochainkit.Gateway{Base: base}
	p, err := gw.Platform(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Shards) < 2 {
		t.Fatalf("need at least 2 shards, platform has %d", len(p.Shards))
	}
	src, err := secret.NewEnvironment(secret.Config{Environment: "GOCHAINKIT_KEYSTORE_PASSWORD"}, struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	store, err := keystore.NewEncryptedFile(keystore.FileConfig{Directory: os.Getenv("WALLETKIT_GCK_KEYSTORE")}, src)
	if err != nil {
		t.Fatal(err)
	}
	ks, err := kssigner.New(kssigner.Config{KeyID: keycap.ID(keyID)}, kssigner.Deps{Store: store})
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.KeystoreAccount(ctx, ks)
	if err != nil {
		t.Fatal(err)
	}
	signer := gochainkit.KeystoreSigner{S: ks}
	addr, _ := gochainkit.ParseAddress(a.Address)
	to := bob()
	record(t, "platform", map[string]any{"platform": p.Platform, "shards": p.Shards, "account": a.Address})

	state := func(s uint32, who [32]byte) gochainkit.AccountState {
		t.Helper()
		st, err := gw.Account(ctx, s, who)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	// send signs tx (Shard set, nonce = current + 1, fee = executing chain's
	// quote), first submits tampered copies that the node must reject, then
	// the original, waits for the receipt and checks balances and nonces on
	// every shard.
	send := func(name string, tx gochainkit.Tx, sign walletkit.Signer[[]byte]) gochainkit.Signed {
		t.Helper()
		s := *tx.Shard
		before := make([]gochainkit.AccountState, len(p.Shards))
		for i := range p.Shards {
			before[i] = state(uint32(i), addr)
		}
		tx.Nonce = before[s].Nonce + 1
		if tx.Fee, err = p.Quote(tx); err != nil {
			t.Fatal(err)
		}
		signed, err := gochainkit.Sign(ctx, p, a, tx, sign)
		if err != nil {
			t.Fatalf("%s: sign: %v", name, err)
		}
		other := (s + 1) % uint32(len(p.Shards))
		for field, v := range map[string]any{"Shard": other, "Fee": tx.Fee + 1, "Nonce": tx.Nonce + 1, "Amount": tx.Amount + 1} {
			forged := tamper(t, signed, field, v)
			_, err := gw.Submit(ctx, forged)
			var api *gochainkit.APIError
			if !errors.As(err, &api) || api.Status/100 != 4 {
				t.Fatalf("%s: tampered %s: node answered %v, want 4xx", name, field, err)
			}
			record(t, name+": tampered "+field+" rejected", map[string]any{"status": api.Status, "code": api.Code})
		}
		adm, err := gw.Submit(ctx, signed)
		if err != nil {
			t.Fatalf("%s: submit: %v", name, err)
		}
		r, err := gw.Wait(ctx, signed)
		if err != nil {
			t.Fatalf("%s: receipt: %v", name, err)
		}
		after := make([]gochainkit.AccountState, len(p.Shards))
		for i := range p.Shards {
			after[i] = state(uint32(i), addr)
		}
		for i := range p.Shards {
			wantBal, wantNonce := before[i].Balance, before[i].Nonce
			if uint32(i) == s {
				wantBal, wantNonce = wantBal-tx.Amount-tx.Fee, wantNonce+1
			}
			if after[i].Balance != wantBal || after[i].Nonce != wantNonce {
				t.Fatalf("%s: shard %d balance/nonce %d/%d, want %d/%d", name, i, after[i].Balance, after[i].Nonce, wantBal, wantNonce)
			}
		}
		record(t, name, map[string]any{"id": signed.ID, "shard": s, "dstShard": tx.DstShard, "nonce": tx.Nonce, "fee": tx.Fee, "amount": tx.Amount,
			"admission": adm.Status, "receipt": r, "balanceBefore": before[s].Balance, "balanceAfter": after[s].Balance, "nonceAfter": after[s].Nonce})
		return signed
	}

	// 1. Transfer on shard 1, keystore signer, no passkey.
	first := send("transfer shard 1", gochainkit.Tx{Kind: account.KindTransfer, Shard: account.ShardID(1), To: to, Amount: 100}, signer)

	// Resubmitting the confirmed transaction does not execute it again.
	if adm, err := gw.Submit(ctx, first); err == nil && adm.Status != "confirmed" {
		t.Fatalf("resubmission admitted as %q", adm.Status)
	}
	if st := state(1, addr); st.Nonce != mustDecode(t, first).Nonce {
		t.Fatalf("resubmission changed nonce to %d", st.Nonce)
	}
	record(t, "resubmission not re-executed", map[string]any{"id": first.ID})

	// 2. Passkey-approved transfer on shard 0.
	c := &clock{time.Now()}
	ps := passkey.NewMemStore()
	svc, err := passkey.New(passkey.Config{RPID: rpID, RPDisplayName: "WalletKit", RPOrigins: []string{origin}, Now: c.now}, ps)
	if err != nil {
		t.Fatal(err)
	}
	user := []byte("live-user")
	ps.PutUser(passkey.User{ID: user, Name: "alice", DisplayName: "Alice"})
	dev := virtualauthn.New(rpID, origin)
	rid, ropts, err := svc.BeginRegistration(ctx, user, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FinishRegistration(ctx, rid, dev.Create(ropts)); err != nil {
		t.Fatal(err)
	}
	tx := gochainkit.Tx{Kind: account.KindTransfer, Shard: account.ShardID(0), To: to, Amount: 70}
	tx.Nonce = state(0, addr).Nonce + 1
	if tx.Fee, err = p.Quote(tx); err != nil {
		t.Fatal(err)
	}
	payload, err := gochainkit.Adapter{P: p}.SigningBytes(a, tx)
	if err != nil {
		t.Fatal(err)
	}
	intent := passkey.Intent{ChainID: a.ChainID, Account: a.Address, Payload: payload, Summary: fmt.Sprintf("Send %d on shard 0, fee %d", tx.Amount, tx.Fee)}
	u, _ := ps.User(ctx, user)
	cid, copts, err := svc.BeginAuthorization(ctx, u, intent)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := svc.FinishAuthorization(ctx, cid, intent, dev.Get(copts, user))
	if err != nil {
		t.Fatal(err)
	}
	moved := tx
	moved.Shard = account.ShardID(1)
	moved.Fee, _ = p.Quote(moved) // valid on shard 1, but not what the passkey approved
	if _, err := gochainkit.Sign(ctx, p, a, moved, passkey.Guard[[]byte](signer, auth)); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("passkey approval reused for another shard: %v", err)
	}
	record(t, "passkey approval refused for shard 1", nil)
	send("passkey-approved transfer shard 0", tx, passkey.Guard[[]byte](signer, auth))
	if _, err := gochainkit.Sign(ctx, p, a, tx, passkey.Guard[[]byte](signer, auth)); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("passkey approval used twice: %v", err)
	}
	record(t, "passkey approval single use", nil)

	// 3. Cross-shard transfer 0 -> 1: charged and receipted on shard 0.
	x := send("cross-shard 0->1", gochainkit.Tx{Kind: account.KindXTransfer, Shard: account.ShardID(0), DstShard: account.ShardID(1), To: to, Amount: 30}, signer)

	// 4. The transfer by origin and ID (GoChainKit S6 /v1/transfers). A
	// gateway without the endpoint must say so (ErrNoTransferQuery), never
	// a status; WALLETKIT_GCK_S6=1 requires the endpoint.
	v, err := gw.TransferOf(ctx, p, x)
	if errors.Is(err, gochainkit.ErrNoTransferQuery) && os.Getenv("WALLETKIT_GCK_S6") != "1" {
		record(t, "transfer query unsupported (pre-S6 gateway)", map[string]any{"error": err.Error()})
		return
	}
	if err != nil {
		t.Fatalf("transfer query: %v", err)
	}
	// Single queries, polled here only to collect evidence; following a
	// transfer (stages, revocation) is GoChainKit's tracker.
	seen := ""
	for {
		key := fmt.Sprint(v.Status, v.Final, hopBlocks(v))
		if key != seen {
			seen = key
			record(t, "transfer view", v)
		}
		if v.Status == gochainkit.TransferCredited && v.Final {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("transfer %d/%s not final: last %s final=%v", x.Shard, x.ID, v.Status, v.Final)
		case <-time.After(time.Second):
		}
		if v, err = gw.TransferOf(ctx, p, x); err != nil {
			t.Fatalf("transfer query: %v", err)
		}
	}
	if last := v.Hops[len(v.Hops)-1]; last.Shard != 1 || last.Role != "credited" {
		t.Fatalf("last hop %+v", last)
	}
	// The same ID under another origin is another message: unknown.
	w, err := gw.Transfer(ctx, 1, x.ID)
	if err != nil || w.Status != gochainkit.TransferUnknown {
		t.Fatalf("ID under origin 1: %+v %v", w, err)
	}
	record(t, "same ID under another origin is unknown", w)
}

// hopBlocks lists the processing blocks of the verified hops.
func hopBlocks(v gochainkit.TransferStatus) []string {
	var out []string
	for _, h := range v.Hops {
		if h.Verified {
			out = append(out, h.Block)
		}
	}
	return out
}

func tamper(t *testing.T, s gochainkit.Signed, field string, v any) gochainkit.Signed {
	t.Helper()
	data, _ := base64.StdEncoding.DecodeString(s.Data)
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	m[field] = v
	data, _ = json.Marshal(m)
	s.Data = base64.StdEncoding.EncodeToString(data)
	return s
}

func mustDecode(t *testing.T, s gochainkit.Signed) gochainkit.Tx {
	t.Helper()
	tx, err := s.Decode()
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

// record logs one evidence line as JSON.
func record(t *testing.T, step string, v any) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"step": step, "data": v})
	t.Logf("EVIDENCE %s", b)
}
