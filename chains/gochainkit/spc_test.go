package gochainkit_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	walletkit "github.com/lengzhao/WalletKit"
	"github.com/lengzhao/WalletKit/chains/gochainkit"
	"github.com/lengzhao/WalletKit/internal/virtualauthn"
	"github.com/lengzhao/WalletKit/passkey"

	"github.com/lengzhao/GoChainKit/model/account"
)

var display = gochainkit.Display{Unit: "GCK", Icon: origin + "/spc-icon.png"}

// spcAssert answers req as a browser that showed exactly req.
func spcAssert(t *testing.T, dev *virtualauthn.Authenticator, req *passkey.PaymentRequest, user []byte, edit func(map[string]any)) []byte {
	t.Helper()
	ch, err := base64.RawURLEncoding.DecodeString(req.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	p := map[string]any{
		"rpId": req.RPID, "topOrigin": dev.Origin, "payeeName": req.PayeeName,
		"total":      map[string]any{"currency": req.Total.Currency, "value": req.Total.Value},
		"instrument": map[string]any{"displayName": req.Instrument.DisplayName, "icon": req.Instrument.Icon, "iconMustBeShown": true},
	}
	if edit != nil {
		edit(p)
	}
	return dev.Assert("payment.get", ch, user, map[string]any{"payment": p})
}

// An account v3 cross-shard transfer approved in the browser's native SPC
// dialog: the dialog shows the full recipient address, the amount and unit,
// and shards, fee and nonce; the approval lets the GoChainKit keystore sign
// that exact envelope once, and the node accepts it.
func TestSPCApprovesAccountV3Transfer(t *testing.T) {
	n, a, signer := setup(t)
	ctx := context.Background()
	store := passkey.NewMemStore()
	svc, err := passkey.New(passkey.Config{RPID: rpID, RPDisplayName: "WalletKit", RPOrigins: []string{origin}}, store)
	if err != nil {
		t.Fatal(err)
	}
	user := []byte("user-1")
	store.PutUser(passkey.User{ID: user, Name: "alice", DisplayName: "Alice"})
	dev := virtualauthn.New(rpID, origin)
	id, opts, err := svc.BeginPaymentRegistration(ctx, user, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.FinishRegistration(ctx, id, dev.Create(opts)); err != nil {
		t.Fatal(err)
	}
	ad := gochainkit.Adapter{P: n.p}
	tx := gochainkit.Tx{Kind: account.KindXTransfer, Shard: account.ShardID(0), DstShard: account.ShardID(1), Nonce: 1, To: bob(), Amount: 50, Fee: 3}

	intent, err := ad.PaymentIntent(a, tx, display)
	if err != nil {
		t.Fatal(err)
	}
	d := intent.Payment
	if d.PayeeName != func() string { b := bob(); return hex.EncodeToString(b[:]) }() || len(d.PayeeName) != 64 || d.Value != "50" || d.Currency != "GCK" ||
		d.InstrumentName != "GoChainKit shard 0 → shard 1 · fee 3 GCK · nonce 1" {
		t.Fatalf("display: %+v", d)
	}
	user1, _ := store.User(ctx, user)
	approve := func(edit func(map[string]any)) (*passkey.Authorization, error) {
		cid, req, err := svc.BeginPaymentConfirmation(ctx, user1, intent)
		if err != nil {
			t.Fatal(err)
		}
		return svc.FinishAuthorization(ctx, cid, intent, spcAssert(t, dev, req, user, edit))
	}

	// The dialog showed a different recipient or amount than the envelope.
	for name, edit := range map[string]func(map[string]any){
		"payee":  func(m map[string]any) { m["payeeName"] = strings.Repeat("0", 64) },
		"amount": func(m map[string]any) { m["total"] = map[string]any{"currency": "GCK", "value": "5"} },
		"shards": func(m map[string]any) {
			m["instrument"] = map[string]any{"displayName": "GoChainKit shard 0 → shard 0 · fee 3 GCK · nonce 1", "icon": display.Icon}
		},
	} {
		if _, err := approve(edit); !errors.Is(err, walletkit.ErrUnauthorized) {
			t.Fatalf("display %s changed: got %v", name, err)
		}
	}

	auth, err := approve(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !auth.SPC {
		t.Fatal("not an SPC approval")
	}
	// Changed after approval: the guard refuses before the key is used.
	for name, mod := range map[string]func(*gochainkit.Tx){
		"recipient":  func(x *gochainkit.Tx) { x.To[0] ^= 1 },
		"amount":     func(x *gochainkit.Tx) { x.Amount = 5000 },
		"same-shard": func(x *gochainkit.Tx) { x.Kind, x.DstShard = account.KindTransfer, nil },
		"fee":        func(x *gochainkit.Tx) { x.Fee = 30 },
	} {
		bad := tx
		mod(&bad)
		if _, err := gochainkit.Sign(ctx, n.p, a, bad, passkey.Guard[[]byte](signer, auth)); !errors.Is(err, walletkit.ErrUnauthorized) {
			t.Fatalf("%s changed after approval: got %v", name, err)
		}
	}
	signed, err := gochainkit.Sign(ctx, n.p, a, tx, passkey.Guard[[]byte](signer, auth))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.admit(0, rawData(t, signed)); err != nil {
		t.Fatalf("node rejected SPC-approved transaction: %v", err)
	}
	if _, err := gochainkit.Sign(ctx, n.p, a, tx, passkey.Guard[[]byte](signer, auth)); !errors.Is(err, walletkit.ErrUnauthorized) {
		t.Fatalf("second use: %v", err)
	}

	// Contract calls cannot be shown as a payment.
	call := gochainkit.Tx{Kind: account.KindCall, Shard: account.ShardID(0), Nonce: 2, To: bob(), GasLimit: 10, Fee: 10}
	if _, err := ad.PaymentIntent(a, call, display); err == nil {
		t.Fatal("contract call accepted for SPC display")
	}
}
