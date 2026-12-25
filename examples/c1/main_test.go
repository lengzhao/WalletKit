package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/lengzhao/GoChainKit/client/gateway"
	"github.com/lengzhao/GoChainKit/common/asset"
	"github.com/lengzhao/WalletKit/internal/virtualauthn"
	"github.com/lengzhao/WalletKit/passkey"
	"os"
	"testing"
	"time"
)

// browserPayment is the "payment" member a browser writes into SPC client
// data after showing req (CollectedClientAdditionalPaymentData).
func browserPayment(req *passkey.PaymentRequest, topOrigin string) map[string]any {
	m := map[string]any{
		"rpId": req.RPID, "topOrigin": topOrigin,
		"total":      map[string]any{"currency": req.Total.Currency, "value": req.Total.Value},
		"instrument": map[string]any{"displayName": req.Instrument.DisplayName, "icon": req.Instrument.Icon, "iconMustBeShown": req.Instrument.IconMustBeShown},
	}
	if req.PayeeName != "" {
		m["payeeName"] = req.PayeeName
	}
	if req.PayeeOrigin != "" {
		m["payeeOrigin"] = req.PayeeOrigin
	}
	return m
}

func spcAssert(t *testing.T, a *virtualauthn.Authenticator, req *passkey.PaymentRequest, user []byte, edit func(map[string]any)) []byte {
	t.Helper()
	ch, err := base64.RawURLEncoding.DecodeString(req.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	p := browserPayment(req, a.Origin)
	if edit != nil {
		edit(p)
	}
	return a.Assert("payment.get", ch, user, map[string]any{"payment": p})
}
func TestFlow(t *testing.T) {
	s := newServer()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	call := func(op string, q request) any {
		v, e := s.call(ctx, op, q)
		if e != nil {
			t.Fatalf("%s: %v", op, e)
		}
		return v
	}
	reject := func(op string, q request) {
		if _, e := s.call(ctx, op, q); e == nil {
			t.Fatalf("accepted %s", op)
		}
	}
	key, sk, _ := ed25519.GenerateKey(nil)
	user := request{Key: key}
	a := virtualauthn.New("localhost", origin)
	c := call("challenge", user).(object)
	reg := request{Key: key, ID: c["id"].(string), Signature: ed25519.Sign(sk, c["message"].([]byte))}
	r := call("register", reg).(object)
	reject("register", reg)
	call("registered", request{ID: r["id"].(string), Credential: a.Create(r["options"].(*protocol.CredentialCreation))})
	if os.Getenv("C1_LIVE") != "1" {
		return
	}
	p, e := s.gw.Platform(ctx)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("chain %x", p.ChainID(1))
	fund := call("faucet", user).(gateway.Admission)
	reject("faucet", user)
	if _, e = s.gw.Wait(ctx, fund.ID, 1); e != nil {
		t.Fatal(e)
	}
	dest, _, _ := ed25519.GenerateKey(nil)
	addr := asset.AddressOf(dest)
	prep := func() object {
		return call("prepare", request{Key: key, To: hex.EncodeToString(addr[:]), Amount: "123"}).(object)
	}
	b := prep()
	q := request{ID: b["id"].(string)}
	call("cancel", q)
	reject("approve", q)
	b = prep()
	q = request{ID: b["id"].(string), Credential: spcAssert(t, a, b["payment"].(*passkey.PaymentRequest), key, func(p map[string]any) { p["payeeName"] = "other" })}
	reject("approve", q)
	b = prep()
	q = request{ID: b["id"].(string), Credential: spcAssert(t, a, b["payment"].(*passkey.PaymentRequest), key, nil)}
	v := call("approve", q).(object)
	reject("approve", q)
	submit := request{ID: v["id"].(string), Signature: ed25519.Sign(sk, v["message"].([]byte))}
	tx := call("submit", submit).(gateway.Admission)
	reject("submit", submit)
	if _, e = s.gw.Wait(ctx, tx.ID, 1); e != nil {
		t.Fatal(e)
	}
	t.Logf("fund %s tx %s receipt %+v", fund.ID, tx.ID, call("receipt", request{ID: tx.ID}))
	from := call("balance", user).(gateway.AccountState)
	to := call("balance", request{Key: dest}).(gateway.AccountState)
	t.Log(from.Balance, from.Nonce, to.Balance)
	if from.Balance.String() != "9876" || to.Balance.String() != "123" || from.Nonce != 1 {
		t.Fatal("unexpected settlement")
	}
}
